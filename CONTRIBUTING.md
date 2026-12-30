# Contributing to VesperOS

Thank you for contributing to **VesperOS**. This repository adheres to **Local-First, Zero-Dependency Stdlib, Day-0 Zero Privacy, and Deterministic Gates First**. Please review the requirements below before opening an Issue or Pull Request.

## 1. Zero-Dependency Environment Requirements

- **Python 3.9+** (core kernel, guards, CLI, and PEP 517 build backend are 100% Python stdlib — **no `pip install`, no Docker**)
- **Git** (required for isolated `git worktree` verification in `heal_arbiter`)
- Supported platforms: macOS (full APFS `clonefile` and `sandbox-exec` support) and Linux (graceful fallback with fail-closed options)

## 2. Local Development & Self-Check (3 Commands)

```sh
# 1. Health check (privacy lint + SQLite FTS5 + redline guard self-tests + adapter probes)
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py doctor --json

# 2. Full unit & regression test suite (165/165 tests)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 3. Day-0 zero-privacy scan gate
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```

> Always run with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to keep the working tree free of `.pyc` and `__pycache__` artifacts.

## 3. Four Hard PR Merge Gates

1. **Zero Dependencies in Core**: `00_constitution/` through `05_engines/`, `vesper.py`, and `_vesper_build.py` must stay 100% Python stdlib (`requires = []`, `dependencies = []`). Optional external tools (such as `srt` or future `jj` integrations) must sit behind pluggable contracts in `02_kernel/adapters.py`.
2. **All Tests Passing (165/165+)**: Every bug fix or feature must ship with deterministic offline unit tests, and `unittest discover -s tests -v` must pass cleanly.
3. **Zero Privacy Violations & Zero Residue**: `03_guards/privacy_lint.py --root . --json` must report `ok: true` and `violation_count: 0`. Never commit personal absolute paths, real emails/accounts, secrets, `.pyc`/`__pycache__`/`.egg-info` artifacts, or runtime state files (keep `brain.db` and `undo_journal` outside the repository via `--state-dir` or `$VESPER_STATE_DIR`).
4. **Constructive Self-Healing Verification (Recommended)**: For bug fixes or guardrail changes, run the built-in 4-gate arbiter to prove the patch fixes the root cause rather than producing a false green:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py arbitrate \
  --repo . \
  --finding /path/to/finding.json \
  --json
```

The 4 gates verify: **base must fail in an isolated `git worktree` -> patch must pass -> full regression must pass -> reverting the patch must re-fail**.

## 4. Issue & PR Guidelines

- **Bug reports**: Include reproduction steps, OS and Python version, expected vs actual output, and a minimal patch or `finding.json` if available.
- **Feature proposals**: Explain which deterministic safety boundary is strengthened, which host protocol is improved, or how idle overhead is reduced.
- **License**: Contributions to this repository are licensed under the [MIT License](LICENSE).
