# Prompt-to-Code Rule Extraction Playbook

> **Division of Labor**: Your **host AI coding assistant** (Claude Code, Codex, Antigravity, Cursor, etc.) reads natural-language policy Markdown and proposes deterministic Python 3.9+ stdlib validators, tests, and a `rule_ledger.json` manifest. **VesperOS stays 100% zero-LLM and zero-network**: its kernel deterministically verifies 1-byte source/code drift, enforces `test_paths` as mandatory `immutable_paths` in 4-gate isolated worktree arbitration, and emits a `HOLD / NO-AUTO-MERGE` morning digest.

---

## Why Crystallize Prose Rules into Code?

- Natural-language rules in `AGENTS.md`, `CLAUDE.md`, or team style guides are easy for an LLM to forget or rationalize around during long unattended runs.
- Deterministic Python 3.9+ stdlib checks run in milliseconds with zero token cost and fail closed with reproducible exit codes.
- Not every prose guideline can be reduced to code (for example, tone, taste, or architectural judgment). VesperOS explicitly records those rules with `"codifiable": false` and a mandatory `"non_codifiable_reason"` so nothing is silently dropped or faked.

---

## 4-Step Workflow

### Step 1 — Host AI Extracts Candidate Rules & Computes Line-Slice Hashes

Ask your host AI agent to inspect a policy document (e.g. `docs/TEAM_POLICY.md`) and partition each obligation into:

1. **Codifiable rules** (`"codifiable": true`): deterministic constraints checkable via pure Python stdlib (file structure, naming, schema fields, forbidden calls, byte budgets).
2. **Prose-only rules** (`"codifiable": false`): subjective or human-judgment guidelines documented with `"non_codifiable_reason"`.

For every rule's exact inclusive 1-based line range `[line_start..line_end]`, compute the deterministic LF-normalized SHA-256 using the VesperOS kernel:

```sh
vesper rules hash-slice --file docs/TEAM_POLICY.md --line-start 12 --line-end 18 --json
```

### Step 2 — Host AI Authoring of Stdlib Validators, Tests & `rule_ledger.json`

For each codifiable rule, the host AI writes:

- A pure-stdlib validator script inside the repository (e.g. `validators/check_rule_001.py`), recording its exact raw-byte SHA-256 in `validator_sha256`.
- One or more immutable unit test files listed in `test_paths` (e.g. `["tests/test_rule_001.py"]`).
- An optional `finding_path` pointing to a `finding.json` (conforming to `01_contracts/finding.schema.json`) when the rule fixes an existing repository violation.
- A `rule_ledger.json` file conforming strictly to [`01_contracts/rule_ledger.schema.json`](../01_contracts/rule_ledger.schema.json):

```json
{
  "schema_version": "1.0",
  "rules": [
    {
      "rule_id": "RULE-001",
      "title": "Forbid bare TODO markers in shipped config files",
      "source_file": "docs/TEAM_POLICY.md",
      "line_start": 12,
      "line_end": 18,
      "source_sha256": "<64-hex-sha256-from-vesper-rules-hash-slice>",
      "codifiable": true,
      "validator_path": "validators/check_rule_001.py",
      "validator_sha256": "<64-hex-sha256-of-validator-bytes>",
      "test_paths": ["tests/test_rule_001.py"],
      "finding_path": "findings/rule_001.finding.json",
      "status": "pending"
    },
    {
      "rule_id": "RULE-002",
      "title": "Keep executive summaries concise and direct",
      "source_file": "docs/TEAM_POLICY.md",
      "line_start": 20,
      "line_end": 23,
      "source_sha256": "<64-hex-sha256-from-vesper-rules-hash-slice>",
      "codifiable": false,
      "non_codifiable_reason": "Editorial conciseness requires human judgment and cannot be decided by a deterministic parser."
    }
  ]
}
```

### Step 3 — Deterministic Drift & Containment Verification (`vesper rules verify`)

Run the zero-LLM drift detector locally or in CI:

```sh
vesper rules verify --ledger rule_ledger.json --repo . --json
```

`05_engines/rule_crystallizer.py` checks fail-closed:

- Strict `rule_ledger.schema.json` conformance (`schema_version: "1.0"`, `additionalProperties: false`, unique `rule_id`).
- Strict repository containment for every path (rejects `..` traversal, absolute paths, and symlink components).
- **1-byte `SOURCE_LINE_DRIFT`** detection whenever `source_file[line_start..line_end]` changes by even one byte.
- **1-byte `VALIDATOR_CODE_DRIFT`** detection whenever `validator_path` changes without re-verifying the ledger.
- Presence of every `test_paths` and optional `finding_path` entry, plus a structured `non_codifiable_report` for human visibility.

### Step 4 — Anti-Test-Tampering Arbitration & `HOLD / NO-AUTO-MERGE` Digest (`vesper rules gate`)

Execute the full deterministic gate:

```sh
vesper rules gate --ledger rule_ledger.json --repo . --mode unattended --json
```

`gate_ledger()` performs three strict guarantees:

1. **Fail-Closed Pre-Check**: Runs `verify_ledger()` first and immediately halts if any rule is invalid or drifted.
2. **Mandatory Anti-Test-Tampering Lock**: For every codifiable rule specifying `finding_path`, runs `HealArbiter` in an isolated `git worktree` and injects `rule["test_paths"]` as **mandatory arbiter-level `immutable_paths`**. Even if an untrusted agent omits `immutable_paths` from `finding.json`, any patch attempting to modify, delete, rename, or replace a listed test file is rejected before `verify_cmd` executes (`PATCH_TOUCHES_IMMUTABLE`).
3. **Human-in-the-Loop Default (`HOLD / NO-AUTO-MERGE`)**: Emits a compact 1-card 3-line morning digest strictly defaulting to `HOLD / NO-AUTO-MERGE`—VesperOS never auto-merges or pushes crystallized rules without explicit human approval.

---

## Safety Invariants

- Zero LLM API calls, zero network access, and zero third-party packages inside VesperOS.
- All ledger and validator files must pass `03_guards/privacy_lint.py` with `0` violations.
- Built-in red-line constitution paths (`00_constitution/`, `03_guards/`) remain locked under G6 cryptographic unlock envelopes and are never weakened by extracted rules.
