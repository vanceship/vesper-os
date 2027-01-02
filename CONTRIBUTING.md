# Contributing to VesperOS

Thank you for contributing to **VesperOS** (`v0.0.18`). This repository adheres to **Local-First, 100% Pure-Rust Single-Engine Runtime, Day-0 Zero Privacy, and Deterministic Gates First**. Please review the requirements below (and [`docs/INSTALL_AND_LIFECYCLE.md`](docs/INSTALL_AND_LIFECYCLE.md) for single-binary packaging and host lifecycle rules) before opening an Issue or Pull Request.

## 1. Environment Requirements

- **Rust 1.88+ (`cargo --offline` / `--locked`)** for the 5-crate zero-network workspace (`crates/vesper-core`, `crates/vesper-guard`, `crates/vesper-ctx`, `crates/vesper-hud`, `crates/vesper`)
- **Python 3.9+ (stdlib only)** solely for running black-box repository verification and release packaging scripts under `scripts/`, `conformance/`, and `tests/`
- **Git** for workspace tracking and clean-tree verification
- Supported targets: macOS Apple Silicon (`aarch64-apple-darwin`, full APFS `clonefile` and XNU Seatbelt support) and Linux x86_64 (`x86_64-unknown-linux-gnu`, portable CoW gate)

## 2. Local Development & Tiered Verification (`scripts/fast_verify.py`)

```sh
# Fast Tier 0 (< 5s): doc_parity_lint + privacy_lint + pure-English gate + test_doc_parity_gate
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 0 --json

# Multi-core Tier 1 (dev & QA): offline Cargo unit tests & release build + parallel black-box tests + 189/189 oracle
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 1 --json

# Pre-release Tier 2: Tier 1 + deterministic tarball packaging + clean-HOME SHA-256 install.sh lifecycle smoke
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 2 --json

# Single-binary health check
cargo build --release --offline --bin vesper
./target/release/vesper doctor --json
```

> Always run Python test/lint drivers with `PYTHONDONTWRITEBYTECODE=1 python3 -B` and run `cargo clean` before finishing so zero `.pyc`, `__pycache__`, or `target/` artifacts remain in the working tree.

## 3. Four Hard PR Merge Gates

1. **Pure-Rust Single Engine & Zero Network Crates**: Product runtime logic lives exclusively in `crates/` (`0` Python product runtime, `0` `.whl` packaging; enforced mechanically by `FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION` in [`scripts/doc_parity_lint.py`](scripts/doc_parity_lint.py)). `Cargo.lock` must contain zero banned network/TLS crates listed in [`deny.toml`](deny.toml), and `scripts/*.py` must contain zero network stdlib imports (`http`, `socket`, `socketserver`, `urllib`, `webbrowser`).
2. **All Cargo Unit Tests, Black-Box Tests & `189/189` Conformance Vectors Passing**: `scripts/fast_verify.py --tier 2` must report `ok: true` with `0` failures across `cargo test`, `conformance/run_oracle.py`, `tests/test_*.py`, and clean-HOME `install.sh` tarball verification.
3. **Zero Privacy Violations, Zero Doc Drift & Pure-ASCII Source**: Both `scripts/privacy_lint.py --root . --json` and `scripts/doc_parity_lint.py --root . --json` must report `ok: true` and `violation_count: 0`. All `.rs`, `.py`, `.sh`, `Cargo.toml`, and `conformance/*.json` files must be 100% pure ASCII (`byte < 128`).
4. **4-Group Porcelain CLI Discipline**: Default `vesper --help` must expose only the 6 daily commands (`activate`, `deactivate`, `uninstall`, `doctor`, `tx`, `rules`) grouped into the 4 pillars, while plumbing and host-hook commands remain operational and documented under `vesper --help-all`.

## 4. License

Contributions are licensed under Apache-2.0 (`Cargo.toml`) and [MIT](LICENSE).
