# 02_kernel — Pluggable Kernel & Stdlib Runtime

This layer abstracts host VCS and OS sandboxing differences behind pure-stdlib contracts and provides the core deterministic runtime engines used by `03_guards/` and `vesper.py`.

## Pluggable Adapters (`adapters.py`)

1. **`VcsUndoAdapter`**:
   - **`GitVcsUndoAdapter`** (production default): Manages ephemeral isolated `git worktree` workspaces (`git worktree add/remove --force`, `git apply` / `git apply -R`) with strict cleanup. Separates read-only checkpoint verification (`verify_checkpoint()`) from explicit worktree mutation (`restore_checkpoint(paths=..., force=...)`).
   - **`JjVcsUndoAdapter`** (experimental reserved slot): Placeholder interface for future `jj-vcs/jj` integration; all methods currently raise `NotImplementedError`.
2. **`SandboxRunnerAdapter`**:
   - **`MacOsSandboxExecRunner`** (macOS default): Enforces process-group timeout termination (`os.killpg`), disables `.pyc` emission, and live-probes `/usr/bin/sandbox-exec` to apply a no-network plus credential-directory write-deny Seatbelt profile when supported by the host.
   - **`BubblewrapSandboxRunner`** (Linux default): Cached live probe (`bwrap --unshare-net --ro-bind / / --dev /dev --proc /proc --die-with-parent -- /bin/sh -c true`) with read-only root, writable workspace/temp binds, credential read-only overlays (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`) after writable binds, and process-group `SIGKILL` timeout enforcement.
   - **`default_sandbox_runner()` & container memory helpers**: Selects the platform-native sandbox runner and reads cgroup v2 (`memory.max`) / v1 (`memory.limit_in_bytes`) + host physical memory to clamp `recommended_max_workers()`.
   - **`SrtSandboxRunnerAdapter`** (implemented optional adapter): Bridges execution to an installed `anthropics/sandbox-runtime` (`srt`) binary when available on the host (not live-verified against upstream `srt` on the macOS release host).

## Core Pure-Stdlib Engines

- **`event_kernel.py`**: Zero-LLM-idle deterministic event scheduler supporting read-only sensor callbacks/hooks, cooldowns, deduplication, batch aggregation, strict `<= 500 B` UTF-8 wake payloads, and host scheduler template generation via `render_launchd_plist()` and `render_systemd_units()` (`vesper emit-timer`). Persists state in `brain.db`.
- **`constitution_compiler.py`**: Compiles a single-source JSON constitution into thin multi-client rule shells and role cards with hard byte budgets, deterministic `manifest.json`, and 1-byte drift detection.
- **`fast_scan_cache.py`**: SQLite WAL content-addressed incremental scan cache with 5-key anti-false-green validation and a 1,000-file cold/warm benchmark harness.
- **`brain_db.py`**: SQLite WAL single-database ledger for events, contracts, bi-temporal facts, atoms, race records, and attention accounting.
- **`compiler_6op.py`**: Deterministic 6-operator data compilation pipeline.
