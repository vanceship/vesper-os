# 02_kernel -- Pluggable Kernel, Output Pager & Ledger Spine

This layer abstracts host VCS and OS sandboxing differences behind pure-stdlib contracts and provides the core deterministic runtime spine used by `python/03_guards/` and `python/vesper.py`.

## Pluggable Adapters (`adapters.py`)

1. **`VcsUndoAdapter`**:
   - **`GitVcsUndoAdapter`** (production default): Manages ephemeral isolated `git worktree` workspaces (`git worktree add/remove --force`, `git apply` / `git apply -R`) with strict cleanup. Separates read-only checkpoint verification (`verify_checkpoint()`) from explicit worktree mutation (`restore_checkpoint(paths=..., force=...)`).
   - **`JjVcsUndoAdapter`** (experimental reserved slot): Placeholder interface for future `jj-vcs/jj` integration; all methods currently raise `NotImplementedError`.
2. **`SandboxRunnerAdapter`**:
   - **`MacOsSandboxExecRunner`** (macOS default): Enforces process-group timeout termination (`os.killpg`), disables `.pyc` emission, and live-probes `/usr/bin/sandbox-exec` to apply a no-network plus credential-directory write-deny Seatbelt profile when supported by the host.
   - **`BubblewrapSandboxRunner`** (Linux default): Cached live probe (`bwrap --unshare-net --ro-bind / / --dev /dev --proc /proc --die-with-parent -- /bin/sh -c true`) with read-only root, writable workspace/temp binds, credential read-only overlays (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`) after writable binds, and process-group `SIGKILL` timeout enforcement.
   - **`default_sandbox_runner()` & container memory helpers**: Selects the platform-native sandbox runner and reads cgroup v2 (`memory.max`) / v1 (`memory.limit_in_bytes`) + host physical memory to clamp `recommended_max_workers()`.
   - **`SrtSandboxRunnerAdapter`** (optional adapter): Bridges execution to an installed `anthropics/sandbox-runtime` (`srt`) binary when available on the host.

## Core Pure-Stdlib Spine Modules

- **`_cli_handlers.py`**: Unified subcommand dispatcher lazily loaded by `vesper.py`.
- **`ledger_spine.py`**: Symlink-refusing `0700`/`0600` append-only `<state_dir>/ledger.jsonl` event spine plus `vesper up` (2-drill onboarding) and `vesper down`.
- **`output_pager.py`**: Process-boundary output folding (`vesper exec` / `vesper page --verify`), cross-backend SHA-256 CAS & `pg-*` readback, consecutive-failure retry circuit breaker (exit `125`), and reversible `vesper slim skills|rules`.
- **`vtx_portable.py`**: Portable pure-stdlib Layer 2.5 `VTX` speculative effect transaction engine (`vesper tx run|undo|read|status`, `cap_backend = "portable_tx_gate"`) sharing the `<state_dir>/vtx/` MVCC undo ring, `19+1` conflict diff disclosure, `--verify-cmd` gate, transitive `--depends-on` lineage ledger, and unified `<state_dir>/blobs/sha256/<2hex>/<64hex>` CAS layout with the native Rust `vesper tx` engine.
- **`constitution_compiler.py`**: Compiles a single-source JSON constitution into thin multi-client rule shells with hard byte budgets, deterministic `manifest.json`, and 1-byte drift detection.
- **`fast_scan_cache.py`**: SQLite WAL content-addressed incremental scan cache with 5-key anti-false-green validation.

*(Early experimental `brain_db.py`, `compiler_6op.py`, and `event_kernel.py` prototypes are archived in `contrib/labs/`.)*
