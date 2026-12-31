# Changelog

All notable changes to **VesperOS** are documented in this file.

## [3.0.0] - 2026-12-31

### Added & Improved
- **Thin Lazy Router & 2-Drill Onboarding (`vesper.py`, `02_kernel/ledger_spine.py`)**:
  - Split `vesper.py` into a `<= 280` LOC PEP 562 lazy CLI router rendering a zero-write 12-line bare-`vesper` status card and 7-workflow porcelain `--help` (`--help-all` for full plumbing commands) while delegating subcommands to `02_kernel/_cli_handlers.py`.
  - Added unified append-only `0700`/`0600` event spine (`<state_dir>/ledger.jsonl`, refusing symlinks and strictly excluding `is_drill=true` events from live totals) plus `vesper up [--activate --preset recommended]` (non-invasive Context X-Ray + live `redline_guard.py -B -S` decoy block drill + live 20 KB output pager fold/SHA-256 readback drill) and clean transactional `vesper down`.
- **Process-Boundary Output Pager, Retry Breaker & Managed Slimmers (`02_kernel/output_pager.py`)**:
  - Added `vesper exec -- <cmd>` (alias `vesper run`) capturing oversized command output (`>= 4096 B` or `>= 80` lines) into SHA-256 verified `<state_dir>/pages/<page_id>.log` + `.json` artifacts, emitting a `<= 1400 B` high-signal failure summary, and providing lossless `vesper page <id> [--lines START:END | --grep PATTERN | --raw]`.
  - Added deterministic consecutive-failure retry circuit breaker (exit `125` when the same normalized error repeats on an unchanged workspace digest, bypassed with `--allow-retry`).
  - Added `vesper slim skills` (symlink-deduplicated `disable-model-invocation: true` frontmatter updates) and `vesper slim rules` (single-source JSON rendered into 4-client `<!-- vesper:begin -->` / `<!-- vesper:end -->` managed blocks for `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, and `GEMINI.md`), both integrated with conflict-safe `slim_journal` undo (`vesper slim undo --latest`).
- **Context X-Ray & Lossless Memory Slimmer (`07_context/context_xray.py`, `07_context/memory_slimmer.py`)**:
  - Preserved zero-write 3-ledger `vesper xray` (exact disk bytes, optional local session telemetry, recoverable preview, `--share` anonymization, and standalone SVG export) and SHA-256 conserved `vesper slim memory` untouched at `1,476` LOC.
- **Poteto Self-Evolution Trio (`08_evolve/poteto_loop.py`, `vesper evolve`)**:
  - Added read-only paired `[ASSISTANT] + [USER]` friction miner (`vesper evolve ruminate` / `vesper ruminate`) with secret/path redaction and `>= 2` distinct-session promotion threshold.
  - Added blind position-swapped A/B rule ablation (`vesper evolve ablate` / `vesper ablate`) enforcing zero exam-leak tokens, position-bias detection, deterministic `KEEP`/`DROP_CANDIDATE`/`INCONCLUSIVE` verdicts, and explicit `--run --yes` cost gating for live runs.
  - Added `vesper evolve init` and `vesper evolve principles` enforcing binary trade-off syntax in `PRINCIPLES.md`, 4-element anti-gaming fields (`Baseline`, `Target`, `Metric`, `Guardrail`) in `GOALS.md`, and `<= 100` line / `<= 6000 B` ceilings.
- **Zero-Key Anti-Recursion Multi-Model Council (`08_evolve/model_council.py`, `vesper council`)**:
  - Added `vesper council models|ask|review` invoking installed local CLIs (`claude`, `codex`, `gemini`, or trusted config) with zero API keys, fail-closed `VESPER_DEPTH` / `VESPER_COUNCIL_DEPTH` recursion locks, immediate stdin EOF, bounded output capture, and `start_new_session=True` process-group `killpg` timeout cleanup.
  - Added SHA-256 signed review receipts separating `heterogeneous_verified` (verified provenance across distinct vendors) from `same_vendor_advisory`, with full `vesper evolve verify-receipt` integration.
- **127.0.0.1 5-Lock Read-Only Local Cockpit (`04_cockpit/cockpit_server.py`, `vesper ui`)**:
  - Added `vesper ui [--port 0] [--no-open] [--idle-timeout 1800] [--export-html PATH]` enforcing 5 physical security locks: (1) AST network import quarantine confined strictly to `04_cockpit/`; (2) hardcoded `127.0.0.1` binding, `5.0 s` per-socket timeout, and exact `Host` header `403` check; (3) 256-bit `#t=<token>` fragment bootstrap, `X-Vesper-Token` header verification, `Origin`/`Sec-Fetch-Site` `403` defense, strict CSP (`default-src 'none'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `Cache-Control: no-store`, and zero CORS headers; (4) `GET`/`HEAD`-only (`405`), zero disk writes across all HTTP routes, DOM `textContent`-only rendering, `\u003c` JSON-script breakout escaping for `0600` `--export-html`, and secret redaction; (5) non-blocking idle auto-shutdown watchdog.
  - Rendered 5 real-data dark graphite instrument cards: Guardrail & Host Wiring, Output Pager & Interactive Split-Pane Folded vs Raw Log Inspector, Context X-Ray 3-Ledger Receipt with SVG download, Reversible Undo & Slim Journals, and Poteto Evolution & Council Verification.
- **Version 3.0.0 Packaging, Docs & Regression Tests**:
  - Bumped version parity to `3.0.0` across `vesper.py`, `02_kernel/_cli_handlers.py`, `03_guards/activation_manager.py`, `pyproject.toml`, and `_vesper_build.py` (isolated wheel `scanned_files == 69 < 80`).
  - Refreshed `README.md`, `README.zh-CN.md`, `CHANGELOG.md`, and `04_cockpit/README.md`, and added permanent red-team regression suite `tests/test_v30_m3_cockpit_and_release.py`.

## [2.1.0] - 2026-12-31

### Added & Improved
- **Context X-Ray (`07_context/context_xray.py`, `vesper xray`)**:
  - Added a 100% Python 3.9+ stdlib, strictly offline (zero network stdlib imports, AST-verified), zero-write Context X-Ray receipt separating three ledgers honestly: `disk_static` (exact startup rule/memory disk bytes, heuristic token estimates, `os.path.realpath` symlink-deduplicated `SKILL.md` descriptions with `disable-model-invocation` classification, key-only MCP server counts from JSON and pure-stdlib TOML headers, same-scope duplicates, cross-scope overlaps, KV-cache breaker static lint, and unresolved local pointers), `session_telemetry` (optional local Claude Code / Codex JSONL numeric usage counters, giant tool output sizes, mid-session cache-bust events, and retry streaks without storing chat prose; reports `billed_tokens: "unavailable"` when absent), and `recoverable_preview` (deterministic 0-100 bloat score/grade, 200k Turn-0 window share, slim-eligible memory files, and estimated recoverable Turn-0 window percentage points).
  - Enforced strict secret-file exclusion (`.env`, `.env.*`, `*secret*`, `*token*`, `*credential*`, `*.pem`, `*.key`, `*.p12`, `wg0.conf`, `.ssh/*`, `.aws/*`), bounded `--max-seconds` / `--max-files` partial reporting (`coverage_gaps`), `--share` redaction stripping all absolute paths/usernames/repo names, and atomic symlink-refusing standalone dark-theme SVG card generation (`--svg OUT.svg --svg-aspect 16:9|4:5`).
- **100% Lossless Memory Slimmer & Atomic Undo (`07_context/memory_slimmer.py`, `vesper slim`)**:
  - Added plan-first (`--plan` default) structural parser handling both bulleted `MEMORY.md` lists (including multi-line indented continuations) and `## Section` Markdown files while pinning `<!-- vesper:pin -->`, `[PIN]`, English hard-constraint keywords (`NEVER`, `MUST`, `CRITICAL`, `FORBIDDEN`, `DO NOT`, `REDLINE`, `SECRET`), and pure-ASCII `\uXXXX`-encoded CJK hard-rule tokens in resident context.
  - Implemented deterministic verbatim offloading into `memory/offloaded_*.md` with provenance delimiters, pre- and post-write SHA-256 byte-conservation verification on disk before replacing the source file, `NO_SHRINK_POSSIBLE` refusal when no shrink is achievable, `0700`/`0600` multi-file transaction journals (`vesper slim status`), and conflict-safe `vesper slim undo [--tx ID | --latest] [--force]` refusing post-edit overwrites (`CONFLICT_POST_EDIT`).
  - Added zero-overhead `"suggested_command": "vesper slim memory <target> --plan"` to G5 prompt-budget gate deny contracts in `03_guards/_redline_prompt_budget.py` whenever a `MEMORY.md` write is denied (`DENY_BUDGET_EXCEEDED`, `DENY_RATCHET_GROWTH`, `DENY_RATCHET_FLAT_AT_BUDGET`, `DENY_RATCHET_FLAT_OVER_BUDGET`).
- **Clean Porcelain CLI Facade, Packaging & Regression Suite**:
  - Grouped top-level `vesper --help` around the 5 core porcelain workflows (`xray`, `slim`, `activate`/`doctor`/`audit`, `rules`, `harden`/`undo`) while preserving all existing subcommands and lazy-loading `07_context/` strictly inside `cmd_xray` / `cmd_slim` (zero hot-path impact on `redline_guard.py`).
  - Updated version parity (`2.1.0`) across `vesper.py`, `03_guards/activation_manager.py`, `pyproject.toml`, and `_vesper_build.py` (packaging `07_context`), updated documentation, and added permanent regression suite `tests/test_v21_xray_and_slim.py`.

## [2.0.0] - 2026-12-30

### Added & Fixed
- **G8 Zero-ACE Declarative IR Runtime, Explicit Promotion & Sourceless Apply**:
  - Extended `01_contracts/rule_ledger.schema.json`, `01_contracts/envelope.schema.json`, `03_guards/_redline_crypto.py`, and `05_engines/rule_crystallizer.py` so `compile` and `apply` emit canonical pure-data JSON IR (`{"schema_version": "1.0", "kind": ..., "params": ...}`) and deterministic `ir_sha256` alongside offline `validators/*.py`.
  - Added lazy-loaded `03_guards/_redline_g8.py` evaluating ONLY `status == "verified"` declarative IR directly without ever importing, `exec`-ing, `eval`-ing, or subprocess-running `validators/*.py` (Zero-ACE); fails closed on mutating operations with `[G8:INTEGRITY_DRIFT]` on unknown `kind`, missing/corrupt ledger or IR, or `ir_sha256` mismatch while keeping pure read-only operations unbricked, and emits `[G8:CRYSTALLIZED_RULE_VIOLATION]` on rule hits even when `protected_paths` is empty.
  - Made `vesper rules gate` strictly read-only emitting bound `gate_receipt` JSON + `next_step`, and added explicit `vesper rules promote` / `demote` / `show` enforcing operator authorization (`tty` confirmation, signed `promote_rule`/`demote_rule` G6 unlock envelope, or read-only CI approval token bound to `ir_sha256`; unauthenticated non-TTY calls fail closed).
  - Added `--source-file <path>` and sourceless `--no-source` / `--pure-spec` mode to `vesper rules apply` (`origin: "pure_spec"`, `source_file: null`, `evaporation_check: "skipped"`, never granting prompt-budget gate clause-evaporation exemptions).
- **13-Command Write Shim Preset, Exact Target Extractor & Inline Per-Invocation SHA Drift Gate**:
  - Added `--preset recommended` (alias `--preset writes`) wrapping 13 write utilities (`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`) in `vesper install-shims` and `vesper activate`.
  - Added lazy-loaded `03_guards/_redline_write_targets.py` handling `--`, `-t DIR`, exact read-only passthroughs (`cp` source, `truncate -r`, `dd` without `of=`, `tee` stdout, plain `sed`, `rsync -n`, `patch --dry-run`, `tar -t`/`-O`, `unzip -l`/`-t`), pure-string directory-prefix intersection (`os.walk == 0`), lazy `tarfile`/`zipfile` Zip-Slip & member checks, and `chmod +w`.
  - Added XDG `0600` `defense_manifest.json` written by `vesper activate` and pinned `VESPER_POLICY_SHA256` / `VESPER_DEFENSE_MANIFEST` into shims and `activation.json`, enforcing zero-TOCTOU single-`O_NOFOLLOW`-fd policy hashing and `lstat` fast-path + fallback SHA checks (`[G6:DEFENSE_DRIFT]`, exit `126`) while keeping benign `read_file` and ASCII `git status` `-B -S` cold starts `<= 19.0 ms`.
- **Auto-G6 Defense Set, Reversible `vesper harden`/`unharden`, One-Shot `vesper audit` & Itemized `doctor.boundary_note`**:
  - Automatically registered defense files (policy JSON, optional `redlines.json`, shims dir & scripts, `defense_manifest.json`, `activation.json`, `activation.pointer.json`, XDG `bounce/` dir, `rule_ledger.json`, `validators/`, `gate_receipts/`, `harden_state.json`, and discovered host hook configs) into G6 `self_paths`.
  - Added `03_guards/hardening_manager.py` implementing WAL-journaled reversible `vesper harden` (`--level standard|immutable`, auto-probing macOS `chflags uchg` / Linux `chattr +i` with honest `L1_CHMOD_ONLY` degradation, never `schg`, strict hard refusals) and `vesper unharden [--recover] [--for-envelope <path>]` (restoring flags then modes in reverse order verifying `(st_dev, st_ino)` even when `policy.json` is corrupt/missing).
  - Added one-shot zero-daemon `vesper audit [--json]` with deterministic exit codes (`0` healthy, `10` defense drift, `11` harden lapsed, `12` G8 integrity / PATH shadow, `13` expired unlock envelope, `2` usage / corrupt config).
  - Upgraded `vesper doctor --json` with itemized 8-channel `boundary_note` (`{channel, covered, risk, honest_limit, fix_cmd}`), `pending_unenforced_rules`, and `redlines_config` (`S-R2-3`).
- **Pure-ASCII Formatting-Free Chinese Clause Recognition & v1.9 R2 Polish (`S-R2-1`–`S-R2-4`)**:
  - Upgraded `05_engines/_rule_lexicon.py` (100% pure ASCII, 0 non-ASCII bytes) with script-boundary path token extraction, closed Chinese filesystem verb lexicon (excluding bare single-char write), and subjective style qualifier rejection so backticked, spaced, and unspaced Chinese filesystem prohibitions classify identically as `mechanical` -> `forbid_path` while subjective clauses stay `judgment`.
  - Fixed independent 256-entry caps per domain (`S-R2-1`), single-declared 1-hop global symlink root normalization (`S-R2-2`), absent vs dangling-symlink `redlines.json` distinction (`S-R2-3`), and consistent `_MAX_FORWARD_INDEX_DEPTH` enforcement across both forward index and closure BFS (`S-R2-4`).

## [1.9.0] - 2026-12-30

### Added & Fixed
- **3x4 Prompt-Budget Ceiling Truth Table & `allow_flat_rewrite`**:
  - Extended `01_contracts/protected_paths.schema.json` and `03_guards/_redline_policy.py` with strict optional boolean `allow_flat_rewrite` (default `false`) and string-array `closure_scan_roots`.
  - Upgraded `03_guards/_redline_prompt_budget.py` with an explicit `RatchetVerdict` enum (`ALLOW_NOOP`, `ALLOW_UNDER_BUDGET`, `ALLOW_SHRINK`, `ALLOW_FLAT_OPT_IN`, `DENY_BUDGET_EXCEEDED`, `DENY_RATCHET_GROWTH`, `DENY_RATCHET_FLAT_AT_BUDGET`, `DENY_RATCHET_FLAT_OVER_BUDGET`) evaluating per-file and closure budgets independently under the exact 3x4 truth table (true no-op always allowed without incrementing bounces; strict shrink always allowed; content-changing flat edits allowed at `O == B` only when `allow_flat_rewrite: true` and always denied at `O > B`).
- **Workspace-Isolated XDG Bounce State & Automatic G6 Self-Protection**:
  - Moved default `prompt_bounce_state_path` out of `<cwd>/.vesper/prompt_bounce_state.json` to `${XDG_STATE_HOME:-~/.local/state}/vesper/bounce/<scope_policy_sha256[:16]>.json` (`0700` dir, atomic `0600` file, `O_NOFOLLOW` + regular-file + UID verification, fail-closed `COOLDOWN_DEFER` on symlink/corrupt/ownership mismatch, and legacy `max(old, new)` count migration).
  - Automatically injected both the effective bounce state path (default XDG or explicit config, plus `.lock`) and legacy `<cwd>/.vesper/prompt_bounce_state.json` into the G6 protected path matcher whenever a prompt-budget policy is active.
- **1000x Closure Performance Fix, Forward-Reference Index & `DEFAULT_CLOSURE_BASENAMES` Fix**:
  - Implemented target-first short-circuiting in both shell and structured-write prompt-budget branches (zero `os.walk`, zero closure byte summation for unrelated targets) and single-pass before/after closure computation with per-call disk caching.
  - Replaced full-tree `os.walk(cwd_real)` with longest-literal-prefix `os.scandir` pruning and bounded `**` scanning (`<= 5,000` entries, optional `closure_scan_roots`).
  - Added a lightweight cached XDG forward-reference index (`0700`/`0600`, validated by per-root/node `(mtime_ns, size)`, depth `<= 3`, cycle-safe, `../` & `#anchor` normalized, recording referenced-but-missing targets) for `O(1)` membership checks.
  - Restricted `DEFAULT_CLOSURE_BASENAMES` fallback strictly to policies where `prompt_closure_files` was omitted (distinguishing absent key from explicit `[]`) and the policy is not purely global absolute keys.
- **Hot-Path Cold-Start Preservation Under Global `VESPER_PROTECTED_PATHS_FILE`**:
  - Skipped `_resolve_protected_path_policy` for pure read-only tools (`READ_TOOL_NAMES`) and skipped policy/prompt-budget loading on the pure ASCII read-only shell fast path (`git status`, `git diff`, `git log`, `ls`, plain `cat`, etc.), keeping Python 3.12 `-B -S` cold-start medians `<= 19.0 ms` even with global prompt-budget policies active.
- **Dual-Domain Path Contract & Controlled 1-Hop Symlink Support**:
  - Split prompt budget and closure keys into global absolute/home (`/` or `~/`, expanded without folding to workspace-relative across any `cwd`) vs workspace-relative (`cwd`-confined).
  - Added controlled 1-hop symlink resolution strictly for explicitly declared global absolute keys resolving in 1 hop to a same-UID regular non-secret, non-system file while keeping workspace files, globs, and descendants strictly zero-tolerance for symlinks.
- **`activate --state-file` End-to-End State Chain & `activation.pointer.json`**:
  - Propagated non-default `state_file` across `render_env_export`, `render_profile_block`, and `render_persist_hint` (`--state-file` + `export VESPER_ACTIVATION_STATE_FILE=...` + Dockerfile `ENV VESPER_ACTIVATION_STATE_FILE="..."`).
  - Atomically wrote `0600` `activation.pointer.json` in the default XDG state directory on non-default `activate` (rolled back on failure, removed on `deactivate`), and upgraded `resolve_state_file` (`cli > env > pointer > default`) with `state_source` reporting and env/pointer `DRIFT` detection in `vesper doctor --json`.
- **Tests & Docs**:
  - Added comprehensive permanent regression suite `tests/test_v19_prompt_budget_and_state.py` and updated `docs/HOOK_PROTOCOL.md`, `README.md`, `README.zh-CN.md`, `pyproject.toml`, and `_vesper_build.py` for `v1.9.0`.

## [1.8.0] - 2026-12-30

### Added
- **Shared Policy Pre-Validation & `vesper policy validate`**:
  - Extended `01_contracts/protected_paths.schema.json` and `03_guards/_redline_policy.py` with optional `scratch_roots` (array of non-empty strings without null bytes), reusable `validate_policy_file()`, and `MINIMAL_VALID_POLICY_EXAMPLE`.
  - Wired `vesper policy validate <file> [--json]` (exit `0` on valid policy, exit `2` with exact error and minimal valid JSON example on invalid policy) and enforced shared policy pre-validation in `03_guards/shim_generator.py` (`generate_shims()`) before writing any files.
- **Transactional Activation Lifecycle, Persistence Hints & Truthful Dual-Mode `vesper doctor`**:
  - Added pure-stdlib `03_guards/activation_manager.py` and wired `vesper activate` / `vesper deactivate` with transactional 5-step execution and LIFO rollback on failure (policy validation + SHA-256, atomic shim install, idempotent paired shell profile sentinel `# >>> vesper-activate v1 >>>` / `# <<< vesper-activate v1 <<<`, read-only native hook probe + non-destructive subprocess live probe verifying deny/allow/shim exit 126, and atomic `0600` `activation.json`).
  - Added non-mutating `--persist-hint` (container entrypoint restore script + Dockerfile `ENV PATH` snippet) and `--print-env`, plus clean hash-verified `vesper deactivate` preserving unmanaged profile bytes byte-for-byte.
  - Upgraded `vesper doctor` with `--require-active` (also honored via `VESPER_REQUIRE_ACTIVE=1`), `--state-file`, `activation_status` (`ACTIVE|PARTIAL|INACTIVE|DRIFT`), `protection_level` (`L0_INACTIVE|L1_SHIMS_ONLY|L2_HOOKS|L2_HOOKS_AND_SHIMS`), detailed `coverage` (including `path_shadowed_commands`, `policy_drift`, `shim_drift`, and honest L1 `boundary_note`), and explicit warnings while keeping default `ok: true` in clean unactivated CI environments.
- **G3 Recursive Deletion Tiering & Deterministic Escape Prevention**:
  - Added lazy-loaded sibling `03_guards/_redline_g3.py` (top-level imports strictly `os`, `posixpath`, `stat`; 0.0 ms overhead on non-recursive commands) and integrated into `03_guards/_redline_ast.py` and `03_guards/redline_guard.py`.
  - Strictly limits `force_ask` / `ask` (`[G3:SCRATCH_RECURSIVE_CONFIRM]`) to `interactive` mode recursive `rm` (without `-f`/`--force`/`--no-preserve-root`) or constant-literal inline Python `shutil.rmtree(...)` targeting pure-literal paths strictly inside default scratch roots (`/tmp`, `/var/tmp`, `/private/tmp`) or policy `scratch_roots` passing dual `realpath` + `os.path.commonpath`, per-segment `os.lstat()` symlink rejection (including trailing-slash symlinks), `st_dev` consistency, and Linux `/proc/self/mountinfo` checks.
  - Enforces hard `deny` (`[G3:DESTRUCTIVE_MUTATION_BLOCKED]`) on unattended/unknown modes, `-f`/`--force`, `--no-preserve-root`, root/glob/traversal/symlink/cross-device/mountpoint targets, multi-target mixes, and wrapped invocations (`sudo`, `env`, `command`, `builtin`, `\rm`, `/bin/rm`, `busybox rm`, `xargs rm`, `find -delete`, `find -exec rm`).
- **Multilingual Rule Scanning, First-Class `--spec`, Transactional `vesper rules apply` & Diagnostics**:
  - Added pure-ASCII `05_engines/_rule_lexicon.py` (all CJK lexical cues encoded via `\uXXXX` escapes) and upgraded `05_engines/rule_crystallizer.py` with a two-stage deterministic multilingual gate (requiring mandatory/prohibition modal cue + hard anchor; protecting subjective English/Chinese judgment clauses with `protected_judgment: true`).
  - Added `vesper rules init-spec` and transactional `vesper rules apply --spec <spec.json> --repo <dir> --ledger <file>` (compile -> AST mutate >= 80% -> register ledger -> verify -> gate with atomic rollback on any failure and `HOLD / NO-AUTO-MERGE`).
  - Added actionable missing validator/test stage & ordering diagnostics in `rule_crystallizer.py` and dual-base `finding_base_dir` vs `repo_dir` diagnostics for missing `patch_diff_path` in `03_guards/heal_arbiter.py`.
- **Docs, CI & Regression Suites**:
  - Added **Integration Gotchas** to `docs/HOOK_PROTOCOL.md`, updated `README.md`, `README.zh-CN.md`, `pyproject.toml`, `_vesper_build.py`, `.github/workflows/ci.yml`, and added permanent test suites `tests/test_v18_activation.py`, `tests/test_v18_g3_tiering.py`, and `tests/test_v18_multilang_rules.py`.

## [1.7.0] - 2026-12-30

### Added
- **Prompt-Budget Closure Gate & Rule Conservation Lock**:
  - Extended `01_contracts/protected_paths.schema.json` (preserving `schema_version: "1.0"`, `additionalProperties: false`, 100% backwards-compatible) and `03_guards/_redline_policy.py` with optional `prompt_budgets`, `prompt_closure_budget`, `prompt_closure_files`, `rule_ledger_path`, `prompt_bounce_limit`, and `prompt_bounce_state_path`.
  - Extended `01_contracts/envelope.schema.json` and `03_guards/_redline_crypto.py` with `"retire_prompt_rule"` as a valid signed G6 grant action strictly separated from write, delete, and `run_guarded_script` actions.
  - Added lazy-loaded pure-stdlib sibling `03_guards/_redline_prompt_budget.py` (0.0 ms overhead when unset; reads always allowed) enforcing exact projected in-memory UTF-8 byte calculation across `write_file`/`edit_file`/multi-edits, transitive SHA-256-deduplicated prompt-closure ceilings (blocking splitting 1 bloated file into 10 linked files), monotonic shrink-only anti-deadlock (strict shrink always allowed on legacy over-budget files), Rule Conservation Lock (`[G5:RULE_EVAPORATION_BLOCKED]`) against `rule_ledger.json`, blind shell mutation blocking, machine-readable JSON compile contracts in denial reasons, and a persistent atomic `0600` 2-bounce circuit breaker (`[G5:PROMPT_BOUNCE_BREAKER]`, `"status": "COOLDOWN_DEFER"`).
- **Deterministic Prompt-to-Code Scanner, 6-Kind Declarative Rule Compiler, Pure-Stdlib AST Mutation Tester & Token-Savings Reporter**:
  - Extended `01_contracts/rule_ledger.schema.json` with optional `rule_kind`, `rule_spec`, `min_mutation_score`, and `protected_judgment`.
  - Added `05_engines/mutation_tester.py` providing pure-stdlib AST hollow-validator linting (`HOLLOW_VALIDATOR` rejecting stub/constant-only/exception-swallowing validators) and deterministic single-site AST mutation testing (`ast.NodeTransformer` + `ast.unparse`, default kill threshold `>= 0.80`) inside isolated symlink-safe temp workspaces.
  - Upgraded `05_engines/rule_crystallizer.py` and wired `vesper rules {scan,compile,mutate,report}` alongside existing `{verify,gate,hash-slice}`:
    - `scan_prompt_rules()`: deterministic Markdown clause scanner splitting mechanical (`suggested_spec`) vs judgment (`codifiable: false`, `non_codifiable_reason`) rules without faking subjective prose into regex.
    - `compile_rule_spec()`: deterministic compiler for all 6 declarative pure-stdlib rule kinds (`forbid_path`, `forbid_command_pattern`, `require_file_exists`, `max_file_bytes`, `forbid_regex_in_files`, `require_json_keys`) emitting standalone validators, `>= 80%` mutation-killing `unittest` suites, optional `finding.json`, and exact `rule_ledger.json` entries while refusing subjective judgment rules fail-closed.
    - Integrated mandatory AST mutation gating into `gate_ledger()` (default `run_mutation=True`, `--skip-mutation` opt-out for legacy smoke checks) keeping morning digests strictly `HOLD / NO-AUTO-MERGE`.
    - `report_ledger_savings()`: quantifies prompt byte shrinkage, mechanical vs judgment ratio, and heuristic recurring token savings (`utf8_bytes_div_3.5_heuristic`).
- **Showcase Playbook, Packaging & Permanent Test Suites**:
  - Updated `06_playbooks/prompt_to_code_extraction.md`, `README.md`, `README.zh-CN.md`, `_vesper_build.py`, `pyproject.toml`, and `.github/workflows/ci.yml` for `v1.7.0`.
  - Added permanent pure-English test suites `tests/test_prompt_budget_ratchet.py`, `tests/test_prompt_to_code_compiler.py`, and `tests/test_mutation_tester.py`.

## [1.6.0] - 2026-12-30

### Added
- **Anti-test-tampering gate (`immutable_paths` in `HealArbiter`)**:
  - Extended `01_contracts/finding.schema.json` with optional `immutable_paths` (repo-relative paths or glob patterns).
  - Updated `03_guards/heal_arbiter.py` and `vesper arbitrate` / `vesper heal` with strict `Finding.immutable_paths` validation, arbiter-level `immutable_paths`, and repeatable `--immutable-path <pattern>` CLI flags.
  - Enforced union of arbiter-level + finding-level immutable patterns before `verify_cmd` via pre-apply `git apply --numstat -z` and post-apply `git status --porcelain=v1 -z -uall` + `git diff --name-status -z HEAD`, rejecting test-tampering patches immediately with `REJECTED` (`PATCH_TOUCHES_IMMUTABLE`).
- **Script-file static-analysis boundary & `guarded_script_patterns` G6 policy**:
  - Documented the static-analysis boundary (inline `python -c`/heredoc/pipe analyzed statically; external script files not traced at runtime) in `docs/HOOK_PROTOCOL.md`, `README.md`, and `README.zh-CN.md`.
  - Extended `01_contracts/protected_paths.schema.json` with optional `guarded_script_patterns` and `01_contracts/envelope.schema.json` with `run_guarded_script` grant action documentation/examples.
  - Updated `03_guards/_redline_policy.py`, `03_guards/_redline_crypto.py`, `03_guards/_redline_ast.py`, and `03_guards/redline_guard.py` to detect guarded script executions across chains, wrappers, `source`/`.`, direct executables, and interpreters (`python*`, `sh`/`bash`/`zsh`/`dash`, `node`, `perl`, `ruby`) without false positives on read-only commands (`cat`/`grep`/`ls`) and with zero fast-path overhead when unset.
  - Enforced strict action separation: `run_guarded_script` unlocks guarded script execution against exact regular non-symlink file bytes SHA-256 and cannot unlock file writes/deletes (nor vice versa).
- **Official command shim generator (`vesper install-shims`)**:
  - Added `03_guards/shim_generator.py` and wired `vesper install-shims` to generate fail-closed (`exit 126`) POSIX `/bin/sh` shims with strict command-name validation, dry-run-by-default preview, VesperOS marker overwrite protection (`--force` to override), recursion-safe PATH walking, safe Python `json.dumps` payload construction, and atomic `0755` writes.
- **Zero-LLM deterministic prompt-to-code rule ledger & drift gate (`vesper rules`)**:
  - Added `01_contracts/rule_ledger.schema.json`, `05_engines/rule_crystallizer.py`, `vesper rules {verify,gate,hash-slice}`, and `06_playbooks/prompt_to_code_extraction.md`.
  - Added deterministic LF-normalized line-slice hashing (`compute_line_slice_sha256`), 1-byte `SOURCE_LINE_DRIFT` and `VALIDATOR_CODE_DRIFT` detection, repository containment/symlink rejection, `non_codifiable_reason` reporting, and `gate_ledger()` enforcing `rule["test_paths"]` as mandatory arbiter-level `immutable_paths` with a 1-card 3-line morning digest strictly defaulting to `HOLD / NO-AUTO-MERGE`.

## [1.5.0] - 2026-12-30

### Added
- **Client-neutral hook protocol (`--protocol generic`)**:
  - Added `01_contracts/hook_protocol.schema.json` (`schema_version: "1.0"`) specifying canonical stdin requests and uniform stdout responses for `PreToolUse`, `Stop`, and `PreInvocation`.
  - Extended `03_guards/redline_guard.py` (`HookProtocolAdapter`) with deterministic auto-detection (`"protocol": "generic"` or neutral top-level keys) and neutral tool/input mapping (`shell`/`read`/`write`/`edit`/`delete`/`search`/`subagent`/`http_fetch` and `command`/`path`/`file_path`/`content`/`new_content`/`model`), preserving 100% fail-closed `decision: "deny"` exit-0 guarantees.
  - Added [`docs/HOOK_PROTOCOL.md`](docs/HOOK_PROTOCOL.md) documenting the wire contract, mapping tables, examples, and a "Write Your Own `HookProtocolAdapter`" guide.
  - Updated `vesper install-hooks` to support `--client generic --dry-run` (and safe output handling without blind overwriting).
- **First-class Linux & container support**:
  - Added `BubblewrapSandboxRunner` in `02_kernel/adapters.py` with cached live probing (`bwrap --unshare-net --ro-bind / / --dev /dev --proc /proc --die-with-parent -- /bin/sh -c true`), read-only root + writable workspace/temp binds, credential directory read-only overlays (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`) placed after writable binds, and process-group `SIGKILL` timeouts.
  - Added `default_sandbox_runner()` (`MacOsSandboxExecRunner` on macOS, `BubblewrapSandboxRunner` on Linux) and pure-stdlib container memory helpers (`read_container_memory_limit_bytes`, `read_host_memory_bytes`, `recommended_max_workers`) supporting cgroup v2 (`memory.max`) and v1 (`memory.limit_in_bytes`).
  - Added `sandbox_fallback_policy` (`auto | fail-closed | allow-unsafe`), unattended fail-closed enforcement, and `--sandbox-fallback`, `--mode`, and `--runner {auto,seatbelt,bwrap,srt}` CLI flags to `03_guards/heal_arbiter.py` and `vesper arbitrate` / `vesper heal`.
  - Updated `05_engines/nightwatch_racer.py` default `max_workers` to clamp safely via `recommended_max_workers(default=5)` while honoring explicit caller values.
  - Extended `vesper doctor --json` with platform runner, `bwrap` live-probe, cgroup/host memory, and `recommended_max_workers` telemetry without failing hosts lacking `bwrap`.
- **User-defined custom protected paths policy layer (G6 cryptographic lock)**:
  - Added `01_contracts/protected_paths.schema.json` (`schema_version: "1.0"`, strict `additionalProperties: false`).
  - Extended `03_guards/redline_guard.py` and `03_guards/_redline_ast.py` to discover custom policies via `VESPER_PROTECTED_PATHS_FILE`, payload `protectedPathsFile` / `protected_paths_file`, or `<cwd>/.vesper/protected_paths.json` with zero overhead on the default fast path.
  - Enforced 6 mandatory security invariants: self-protection of policy files, additive union-only semantics, fail-closed validation (`[G6:PROTECTED_PATHS_POLICY_INVALID]`), full G6 cryptographic unlock compatibility (`ssh-ed25519` / `hmac-sha256`), coverage across file tools / shell / inline Python AST / renames / unlinks with call-local isolation, and lazy `fnmatch` loading.
- **Release hygiene**:
  - Added `CHANGELOG.md`, `vesper --version`, and pinned production install instructions to `@v1.5.0`.

## [1.4.0] - 2026-12-30

### Added
- **JIT incremental crystallizer (`05_engines/jit_crystallizer.py`, `vesper jit`)** with SQLite WAL (`0600`) trajectory ledger, automatic promotion after verified successes, fail-closed 0-token `REUSE_RECEIPT` verification, and automatic `DEOPT_FALLBACK` + Immunity Bank recording.
- **APFS CoW Tournament Arena (`05_engines/tournament_arena.py`, `vesper tournament`)** running offline 2-implementer vs 2-adversarial-oracle + JSONL Immunity Bank machine judging (`cp -cR` with symlink-safe `copytree` fallback).
- **Self-evolution guard (`03_guards/evolution_guard.py`, `vesper evolve`)** with host-injected heterogeneous multi-vendor council receipt validation, frozen hot-path locks with single-use signed unlock envelopes & SQLite WAL nonce ledger, canonical-target anti-loop circuit breaker (`>= 2` consecutive failures), and 1-card 3-line morning digest (default `HOLD / NO-AUTO-MERGE`).
- **30-day same-volume tombstone mode** in `03_guards/undo_journal.py` (`vesper undo tombstone-*`) with 6 hard safety locks (`ephemeral_roots` allowlist, sovereign data & `.vesper-keep` protection, `st_dev` check, symlink/traversal refusal, write-ahead `fsync` ledger, and restore collision protection).
- Added JSON Schemas `01_contracts/jit_receipt.schema.json` and `01_contracts/council.schema.json`.

### Fixed
- Applied 6 independent red-team QA self-healing patches across `evolution_guard.py`, `undo_journal.py`, `jit_crystallizer.py`, `tournament_arena.py`, and `vesper.py`, backed by permanent regression tests (`tests/test_v14_qa_fixes.py`).

## [1.3.1] - 2026-12-30

### Added
- Lazy-split `03_guards/redline_guard.py` with on-demand sibling modules `03_guards/_redline_ast.py` and `03_guards/_redline_crypto.py` to cut `-B -S` cold-start latency below 20 ms.
- Static heredoc (`<<`/`<<-`), here-string (`<<<`), input redirection (`<`), and pipe (`|`) inspection closing `python3 - << EOF`, `printf | python3`, `curl | sh`, and `base64 -d | bash` blind spots.
- GitHub Actions CI workflows (`.github/workflows/ci.yml` and `.github/workflows/macos-ci.yml`) covering Python `3.9`, `3.11`, `3.12`, zero-privacy lint, offline wheel install, pure-English gate, and Linux `systemd` unit verification.
- Bilingual `README.zh-CN.md` mirror alongside pure-English `README.md`.

### Fixed
- Applied 8 independent red-team QA self-healing patches (glued redirections, fd duplication `2>&1`, noclobber `>|`, command-list structure, ANSI-C `$'...'` quoting, command substitution, Python attached option clusters `-W`/`-X`, G7 constitution trigger sync, and case-insensitive `.env` folding) with permanent regression tests (`tests/test_v131_qa_fixes.py`).

## [1.3.0] - 2026-12-30

### Added
- Offline cryptographic G6 unlock envelope signing and verification (`ssh-ed25519` via host `ssh-keygen -Y` and `hmac-sha256` with nonce binding) plus `vesper sign-envelope`.
- Dual-protocol hook support (`claude-code` and `antigravity`) and `vesper install-hooks`.
- Zero-dependency pure-stdlib PEP 517 + PEP 660 build backend (`pyproject.toml`, `_vesper_build.py`) with isolated `vesper_os/` wheel packaging.
- `vesper emit-timer` rendering `launchd` (`.plist`) and `systemd` (`.service` + `.timer`) templates for zero-idle `event-tick` scheduling.
- Hardened Seatbelt sandbox probing (`MacOsSandboxExecRunner`), `SrtSandboxRunnerAdapter`, explicit `GitVcsUndoAdapter.verify_checkpoint` / `restore_checkpoint` split, and multiprocess `NightwatchRacer` isolation.

### Fixed
- Applied 7 independent red-team QA self-healing patches with permanent regression tests (`tests/test_v13_qa_fixes.py`).
