# VesperOS Single-Binary Install, Upgrade & Host Lifecycle Guide (`v0.0.19`)

VesperOS (`v0.0.19`) ships as a 100% pure-Rust standalone executable (`vesper`) for **macOS Apple Silicon (`aarch64-apple-darwin`)** and **Linux x86_64 (`x86_64-unknown-linux-gnu`)**. Users need zero Python runtime or Rust toolchain installed to run VesperOS transactions (`vesper tx`), outbound guard hooks (`vesper hook`), lossless output paging (`vesper exec` / `vesper page` / `vesper search`), the 38-lock rule audit (`vesper rules`), health diagnostics (`vesper doctor`), or host lifecycle commands (`vesper activate`, `vesper deactivate`, `vesper uninstall`).

---

## 1. Checksum-Verified Single-Binary Installation (`install.sh`)

Every release publishes four top-level assets:

- `vesper-v0.0.19-aarch64-apple-darwin.tar.gz`
- `vesper-v0.0.19-x86_64-unknown-linux-gnu.tar.gz`
- `install.sh` (POSIX `/bin/sh` installer, [`scripts/install.sh`](../scripts/install.sh))
- `SHA256SUMS.txt` (SHA-256 digests covering both tarballs and `install.sh`)

### Standard Verified Download & Install

```sh
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.19/install.sh &&
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.19/SHA256SUMS.txt &&
(
  if command -v shasum >/dev/null 2>&1; then
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | shasum -a 256 -c -
  else
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | sha256sum -c -
  fi
) &&
sh install.sh --version v0.0.19
```

### Offline / Air-Gapped Tarball Install

```sh
sh install.sh \
  --version v0.0.19 \
  --tarball ./vesper-v0.0.19-aarch64-apple-darwin.tar.gz \
  --checksums ./SHA256SUMS.txt \
  --bin-dir "$HOME/.local/bin"
```

### Fail-Closed Checksum Guarantee

`install.sh` computes the SHA-256 digest of the `.tar.gz` archive using `shasum -a 256` or `sha256sum` **before** running `tar -xzf`. If `SHA256SUMS.txt` is missing, lacks an entry for the archive, or mismatches by even one bit, `install.sh` prints `[VESPER_INSTALL_ERR] SHA-256 verification failed` to `stderr` and exits `1` without touching `--bin-dir` or `$HOME`.

---

## 2. Non-Destructive Host Hook Activation (`vesper activate`)

`vesper activate` wires VesperOS outbound (`G1`--`G8`) and `Stop` hooks into **Claude Code** (`~/.claude/settings.json`) and **Cursor** (`~/.cursor/hooks.json`):

```sh
# Preview planned hook merge without writing files
vesper activate --dry-run --json

# Enable hooks across both Claude Code and Cursor (default: --host all)
vesper activate

# Enable hooks for one host only
vesper activate --host claude
vesper activate --host cursor
```

Safety guarantees enforced by `vesper activate`:

1. **Symlink Refusal (`exit 2`)**: Pre-flight checks refuse symlinked `~/.claude`, `~/.claude/settings.json`, `~/.cursor`, `~/.cursor/hooks.json`, or `<state_dir>/backups` before any file is modified.
2. **Pre-Modification `0600` Backup**: When modifying an existing host config file, VesperOS writes a timestamped `0600` backup under `<state_dir>/backups/host_configs/` first.
3. **Additive JSON Merge**: Existing user keys (`mcpServers`, `permissions`, `env`, `theme`, custom Cursor keys, and third-party hooks) are preserved 100%. Writes use a same-directory `0600` temp file + `fsync` + atomic rename.
4. **Idempotency**: Running `vesper activate` repeatedly never duplicates VesperOS hook entries.

---

## 3. Non-Destructive Disable (`vesper deactivate`)

To turn off VesperOS hooks temporarily while keeping the `vesper` binary and all audit history installed:

```sh
vesper deactivate
# hidden compatibility alias:
vesper disable --host all --json
```

`vesper deactivate` removes **only** VesperOS hook entries from `~/.claude/settings.json` and `~/.cursor/hooks.json`, leaves all user settings and third-party hooks intact (`0600`), and exits `0` idempotently when already disabled or when config files do not exist.

---

## 4. Upgrading Across Releases

Re-running `sh install.sh --version v0.0.19` (or `sh install.sh --version v0.0.19 --activate`) performs an atomic same-directory binary swap (`cp` to `.vesper.tmp.$$` + `chmod 0755` + `mv -f`) into `~/.local/bin/vesper`:

- Preserves 100% of existing `~/.vesper` CAS blobs, SQLite WAL state, and VTX undo history.
- Preserves 100% of user custom keys in `~/.claude/settings.json` and `~/.cursor/hooks.json`.

---

## 5. Clean Uninstallation & Default Data Protection (`vesper uninstall`)

```sh
# Standard uninstall: deactivates hooks first, removes binary, preserves ~/.vesper audit & undo data
vesper uninstall
# or via install.sh:
sh install.sh --uninstall

# Opt-in full purge: also deletes <state_dir> (~/.vesper) logs, CAS blobs, and VTX undo history
vesper uninstall --purge-data
```

Why `vesper uninstall` runs `deactivate --host all` as Step 1:

- Removing `~/.local/bin/vesper` while leaving hook commands active inside `~/.claude/settings.json` or `~/.cursor/hooks.json` would break host editor tool calls with `command not found: vesper`.
- Step 1 strips VesperOS hooks cleanly first (aborting `exit 2` before deleting the binary if any config path is unsafe).
- Step 2 unlinks `vesper` inside `--bin-dir` without following symlinks outside `$HOME`.
- Step 3 **preserves `<state_dir>` (`~/.vesper`) by default** (`state_data_preserved: true`) so you never accidentally lose audit logs or conflict baselines; `<state_dir>` is deleted only when `--purge-data` is explicitly passed.

---

## 6. Building & Verifying From Source

Contributors building on other architectures or modifying the pure-Rust workspace can compile and run all verification gates offline:

```sh
# 1. Build the standalone zero-network Rust binary offline from source
cargo build --release --offline --bin vesper

# 2. Package a deterministic release tarball + SHA256SUMS.txt locally
python3 -B scripts/package_release.py \
  --binary target/release/vesper \
  --target aarch64-apple-darwin \
  --version 0.0.19 \
  --out-dir /tmp/vesper-dist

# 3. Run the 189/189 strict conformance oracle and Tier-2 verification suite
PYTHONDONTWRITEBYTECODE=1 python3 -B conformance/run_oracle.py --rust-bin ./target/release/vesper
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 2 --json
```

See [`docs/HOOK_PROTOCOL.md`](HOOK_PROTOCOL.md) for the client-neutral JSON hook wire specification and [`CONTRIBUTING.md`](../CONTRIBUTING.md) for pull request gates.
