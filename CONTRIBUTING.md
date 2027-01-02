# Contributing to VesperOS

Thank you for contributing to **VesperOS** (`v0.0.17`). This repository adheres to **Local-First, Zero-Dependency Python Stdlib + Zero-Network Rust, Day-0 Zero Privacy, and Deterministic Gates First**. Please review the requirements below (and [`docs/INSTALL_AND_LIFECYCLE.md`](docs/INSTALL_AND_LIFECYCLE.md) for single-binary packaging and host lifecycle rules) before opening an Issue or Pull Request.

## 1. Zero-Dependency Environment Requirements

- **Python 3.9+** (core kernel, guards, cockpit, context slimmer, evolution loop, CLI, and PEP 517/660 build backend are 100% Python stdlib -- **no `pip install`, no Docker**)
- **Git** (required for isolated `git worktree` verification in `heal_arbiter`)
- **Optional Rust 1.88+ (`cargo --offline`)** when modifying the 5-crate zero-network Rust workspace (`crates/vesper-core`, `crates/vesper-guard`, `crates/vesper-ctx`, `crates/vesper-hud`, `crates/vesper`)
- Supported platforms: macOS (full APFS `clonefile` and `sandbox-exec` support) and Linux (`BubblewrapSandboxRunner` and `systemd` unit generation)

## 2. Local Development & Self-Check (Tiered Multi-Core Runner)

```sh
# Fast Tier 0 (< 5s): doc_parity_lint + privacy_lint + pure-English check + test_doc_parity_gate
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 0 --json

# Multi-core Tier 1 (dev & QA): isolated-TMPDIR parallel test pool + serial latency tail + conformance oracle
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 1 --json

# Pre-release Tier 2: dual-Python (3.12 + 3.9) + cold --no-index wheel install & doctor (scanned_files == 62)
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 2 --json

# Health check (privacy lint + SQLite FTS5 + redline guard self-tests + adapter probes)
PYTHONDONTWRITEBYTECODE=1 python3 -B python/vesper.py doctor --json
```

> Always run with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to keep the working tree free of `.pyc` and `__pycache__` artifacts.

## 3. Four Hard PR Merge Gates

1. **Zero Dependencies in Python Core & Zero Network Crates in Rust**: `python/00_constitution/` through `python/08_evolve/`, `python/vesper.py`, and `python/_vesper_build.py` must stay 100% Python stdlib (`requires = []`, `dependencies = []`), with network stdlib imports restricted strictly to `python/04_cockpit/`. The Rust workspace (`Cargo.toml`, `crates/`) must build offline with zero banned network/TLS crates under `deny.toml`. Optional external host tools (such as `srt` or future `jj` integrations) must sit behind pluggable contracts in `python/02_kernel/adapters.py`.
2. **All Tests & Conformance Vectors Passing**: Every bug fix or feature must ship with deterministic offline unit tests. `python/03_guards/fast_verify.py --tier 1` (covering `unittest discover -s tests`, `unittest discover -s contrib/labs/tests`, `conformance/run_oracle.py` `181/181` vectors, and offline Cargo unit tests when touching `crates/`) must pass cleanly across Python `3.9` and `3.12`.
3. **Zero Privacy Violations, Zero Doc Drift & Zero Residue**: Both `python/03_guards/privacy_lint.py --root . --json` and `python/03_guards/doc_parity_lint.py --root . --json` must report `ok: true` and `violation_count: 0`. Never commit personal absolute paths, real emails/accounts, secrets, `.pyc`/`__pycache__`/`.egg-info`/`target/` artifacts, or runtime state files (keep `state.sqlite`, `ledger.jsonl`, `brain.db`, and `undo_journal` outside the repository via `--state-dir` or `$VESPER_STATE_DIR`).
4. **Constructive Self-Healing Verification (Recommended)**: For bug fixes or guardrail changes, run the built-in 4-gate arbiter to prove the patch fixes the root cause rather than producing a false green:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B python/vesper.py arbitrate \
  --repo . \
  --finding /path/to/finding.json \
  --json
```

The 4 gates verify: **base must fail in an isolated `git worktree` -> patch must pass -> full regression must pass -> reverting the patch must re-fail**.

## 4. Issue & PR Guidelines

- **Bug reports**: Include reproduction steps, OS and Python/Rust version, expected vs actual output, and a minimal patch or `finding.json` if available.
- **Feature proposals**: Explain which deterministic safety boundary is strengthened, which host protocol is improved, or how context/idle overhead is reduced.
- **License**: Python contributions are licensed under the [MIT License](LICENSE); the Rust workspace (`Cargo.toml` / `crates/`) declares `Apache-2.0`.
