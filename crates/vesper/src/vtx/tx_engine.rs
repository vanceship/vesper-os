//! `VTX` Speculative Effect Transaction Engine (`run`, `undo`, `read`, `status`).
//!
//! Implements:
//!   - `L0` read-only transactions with no disk staging (`0 B` undo disk) and `L1` CoW
//!     staging with `.gitignore` filtering and `O(|Delta|)` undo pruning (`DAR = 1.0x`);
//!   - 3-Gate Commit Gate: Blast-Radius Auto-Breaker (`exit 70`), `19+1` MVCC 3-way human-edit
//!     protection (`UNDONE_PARTIAL_MVCC`) with `--dry-run`, baseline conflict preservation,
//!     bounded unified diff disclosure, and `--verify-cmd` `deliverable_ready` gate (`exit 76`);
//!   - Transitive `--depends-on` lineage invalidation (`exit 75`) synchronized via `flock(2)`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "macos")]
use std::ffi::{c_char, c_int, CString};
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use vesper_core::cas::validate_sha256_digest;
use vesper_core::fs_safe::{atomic_write_0600, ensure_no_symlink_components, ensure_secure_dir};

use crate::vtx::active_vtx_cap_backend;
use crate::vtx::cas_fold::{
    recall_unified_cas_blob, render_causal_receipt, ReceiptParams, StreamLogCapture,
};
use crate::vtx::sbpl::{
    diagnose_violation, emit_sbpl_profile, is_secret_rel_path, resolve_for_seatbelt, CausalDenial,
    SandboxConfig,
};

#[cfg(target_os = "macos")]
const CLONE_NOFOLLOW: u32 = 0x0001;

const MAX_UNDO_TXS: usize = 32;
const MAX_UNDO_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_UNTRACKED_BYTES: u64 = 2 * 1024 * 1024;

#[cfg(target_os = "macos")]
extern "C" {
    fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
}

pub struct LedgerLock {
    _file: File,
    fd: libc::c_int,
}

impl LedgerLock {
    pub fn acquire(state_dir: &Path) -> Result<Self, String> {
        Self::open(state_dir, false)
    }

    fn open(state_dir: &Path, read_only: bool) -> Result<Self, String> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let lock_dir = state_dir.join("vtx").join("locks");
        if !read_only {
            ensure_secure_dir(&lock_dir).map_err(|e| format!("mkdir vtx/locks: {e}"))?;
        }
        let lock_path = lock_dir.join("ledger.lock");
        ensure_no_symlink_components(&lock_path).map_err(|e| e.to_string())?;
        let file = OpenOptions::new()
            .create(!read_only)
            .read(true)
            .write(!read_only)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)
            .map_err(|e| format!("open ledger.lock: {e}"))?;
        if !file.metadata().is_ok_and(|meta| meta.is_file()) {
            return Err("ledger.lock is not a regular file".to_string());
        }
        let fd = file.as_raw_fd();
        let operation = if read_only { libc::LOCK_SH } else { libc::LOCK_EX };
        let rc = unsafe { libc::flock(fd, operation) };
        if rc != 0 {
            return Err(format!("flock failed: {}", io::Error::last_os_error()));
        }
        Ok(Self { _file: file, fd })
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.fd, libc::LOCK_UN);
        }
    }
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("lstat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path).map_err(|e| format!("readlink {}: {e}", path.display()))?;
        let mut h = Sha256::new();
        h.update(b"symlink:");
        h.update(target.to_string_lossy().as_bytes());
        return Ok(hex::encode(h.finalize()));
    }
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Zero-copy APFS `clonefile(2)` (`CLONE_NOFOLLOW`) on macOS, with clean cross-FS / Linux copy fallback.
pub fn clone_path_cow(src: &Path, dst: &Path) -> Result<bool, String> {
    if let Some(parent) = dst.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir parent {}: {e}", parent.display()))?;
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) {
            if fs::symlink_metadata(dst).is_err() {
                if let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) {
                    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) };
                    if rc == 0 {
                        return Ok(true);
                    }
                }
            } else {
                let tmp_name = format!(
                    ".vtx_cow_{}_{}",
                    std::process::id(),
                    dst.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "tmp".to_string())
                );
                let tmp_dst = dst.with_file_name(tmp_name);
                let _ = fs::remove_file(&tmp_dst);
                if let Ok(c_tmp) = CString::new(tmp_dst.as_os_str().as_bytes()) {
                    let rc = unsafe { clonefile(c_src.as_ptr(), c_tmp.as_ptr(), CLONE_NOFOLLOW) };
                    if rc == 0 {
                        if let Err(e) = fs::rename(&tmp_dst, dst) {
                            let _ = fs::remove_file(&tmp_dst);
                            return Err(format!("atomic rename after clonefile: {e}"));
                        }
                        return Ok(true);
                    }
                }
                let _ = fs::remove_file(&tmp_dst);
            }
        }
    }

    let meta = fs::symlink_metadata(src).map_err(|e| format!("lstat {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src).map_err(|e| format!("readlink: {e}"))?;
        let _ = fs::remove_file(dst);
        std::os::unix::fs::symlink(&target, dst).map_err(|e| format!("symlink: {e}"))?;
    } else {
        let tmp_name = format!(
            ".vtx_cp_{}_{}",
            std::process::id(),
            dst.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "tmp".to_string())
        );
        let tmp_dst = dst.with_file_name(tmp_name);
        fs::copy(src, &tmp_dst).map_err(|e| format!("copy fallback: {e}"))?;
        fs::set_permissions(&tmp_dst, fs::Permissions::from_mode(meta.mode() & 0o7777))
            .map_err(|e| format!("chmod fallback: {e}"))?;
        fs::rename(&tmp_dst, dst).map_err(|e| format!("rename fallback: {e}"))?;
    }
    Ok(false)
}

#[derive(Clone, Debug)]
struct FileSnapshotMeta {
    mtime_sec: i64,
    mtime_nsec: i64,
    size: u64,
    mode: u32,
    ino: u64,
    sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerTxSummary {
    pub tx_id: String,
    pub tier: String,
    pub status: String,
    pub cap_backend: String,
    pub exit_code: i32,
    pub workspace: String,
    pub parent_gen: u64,
    pub gen: u64,
    pub depends_on: Vec<String>,
    pub created_count: usize,
    pub modified_count: usize,
    pub deleted_count: usize,
    pub retained_undo_bytes: u64,
    pub blob_sha256: String,
    pub raw_bytes: usize,
    pub raw_lines: usize,
    pub created_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerFile {
    pub schema_version: String,
    pub current_gen: u64,
    pub tx_order: Vec<String>,
    pub undo_ring: Vec<String>,
    pub txs: BTreeMap<String, LedgerTxSummary>,
}

impl Default for LedgerFile {
    fn default() -> Self {
        Self {
            schema_version: "1.0".to_string(),
            current_gen: 0,
            tx_order: Vec::new(),
            undo_ring: Vec::new(),
            txs: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxDetailRecord {
    pub schema_version: String,
    pub tx_id: String,
    pub tier: String,
    pub status: String,
    pub cap_backend: String,
    pub exit_code: i32,
    pub workspace: String,
    pub command: Vec<String>,
    pub parent_gen: u64,
    pub gen: u64,
    pub depends_on: Vec<String>,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub pre_sha256: BTreeMap<String, String>,
    pub post_sha256: BTreeMap<String, String>,
    pub pre_modes: BTreeMap<String, u32>,
    pub retained_undo_bytes: u64,
    pub blob_sha256: String,
    pub raw_bytes: usize,
    pub raw_lines: usize,
    pub elapsed_ms: f64,
    pub created_ms: i64,
    pub causal_denial: Option<CausalDenial>,
}

#[derive(Clone, Debug)]
pub struct TxRunOptions {
    pub tx_id: String,
    pub tier: String,
    pub workspace: PathBuf,
    pub state_dir: PathBuf,
    pub max_deletes: usize,
    pub depends_on: Vec<String>,
    pub threshold_bytes: usize,
    pub threshold_lines: usize,
    pub force_fold: bool,
    pub as_json: bool,
    pub cmd_argv: Vec<String>,
}

pub fn normalize_tier(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "L0" | "L0_RO" | "RO" => Ok("L0".to_string()),
        "L1" | "L1_TX" | "RW" | "TX" => Ok("L1".to_string()),
        other => Err(format!(
            "invalid --tier {other:?}; expected 'L0' (read-only) or 'L1' (CoW transaction)"
        )),
    }
}

pub fn generate_tx_id() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ms = now.as_millis() as u64;
    let nanos = now.subsec_nanos() as u64;
    let pid = std::process::id() as u64;
    let mut h = Sha256::new();
    h.update(ms.to_le_bytes());
    h.update(nanos.to_le_bytes());
    h.update(pid.to_le_bytes());
    let short = &hex::encode(h.finalize())[..8];
    format!("tx-{ms}-{short}")
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn load_ledger(state_dir: &Path) -> Result<LedgerFile, String> {
    let path = state_dir.join("vtx").join("ledger.json");
    if !path.exists() {
        return Ok(LedgerFile::default());
    }
    ensure_no_symlink_components(&path).map_err(|e| e.to_string())?;
    let raw = fs::read_to_string(&path).map_err(|e| format!("read vtx/ledger.json: {e}"))?;
    serde_json::from_str::<LedgerFile>(&raw).map_err(|e| format!("corrupt vtx/ledger.json: {e}"))
}

fn save_ledger(state_dir: &Path, ledger: &LedgerFile) -> Result<(), String> {
    let vtx_dir = state_dir.join("vtx");
    ensure_secure_dir(&vtx_dir).map_err(|e| format!("mkdir vtx: {e}"))?;
    let path = vtx_dir.join("ledger.json");
    let body = serde_json::to_vec_pretty(ledger).map_err(|e| e.to_string())?;
    atomic_write_0600(&path, &body).map_err(|e| format!("write vtx/ledger.json: {e}"))
}

fn load_tx_detail(state_dir: &Path, tx_id: &str) -> Result<TxDetailRecord, String> {
    validate_tx_id_token(tx_id)?;
    let path = state_dir
        .join("vtx")
        .join("tx")
        .join(format!("{tx_id}.json"));
    ensure_no_symlink_components(&path).map_err(|e| e.to_string())?;
    if !path.is_file() {
        return Err(format!("unknown transaction {tx_id:?} in {}", state_dir.display()));
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read tx {tx_id}: {e}"))?;
    serde_json::from_str::<TxDetailRecord>(&raw).map_err(|e| format!("corrupt tx {tx_id}: {e}"))
}

fn save_tx_detail(state_dir: &Path, detail: &TxDetailRecord) -> Result<(), String> {
    let tx_dir = state_dir.join("vtx").join("tx");
    ensure_secure_dir(&tx_dir).map_err(|e| format!("mkdir vtx/tx: {e}"))?;
    let path = tx_dir.join(format!("{}.json", detail.tx_id));
    let body = serde_json::to_vec_pretty(detail).map_err(|e| e.to_string())?;
    atomic_write_0600(&path, &body).map_err(|e| format!("write tx detail: {e}"))
}

pub fn validate_tx_id_token(tx_id: &str) -> Result<(), String> {
    if tx_id.is_empty()
        || tx_id.len() > 96
        || !tx_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("invalid transaction identifier {tx_id:?}"));
    }
    Ok(())
}

fn is_internal_or_ignored_rel(rel: &str, workspace: &Path, state_dir: &Path) -> bool {
    let norm = rel.replace('\\', "/");
    if norm == ".vesper"
        || norm.starts_with(".vesper/")
        || norm == ".git"
        || norm.starts_with(".git/")
    {
        return true;
    }
    let full = workspace.join(rel);
    if full == state_dir || full.starts_with(state_dir) {
        return true;
    }
    is_secret_rel_path(&norm)
}

/// Discover active tracked + untracked non-ignored files (`<= 2 MiB`), skipping `.gitignore`d
/// directories (`node_modules/`, `target/`, etc.), `.vesper/`, and G1 secrets.
pub fn collect_active_manifest(
    workspace: &Path,
    state_dir: &Path,
    max_untracked_bytes: u64,
) -> Result<BTreeSet<String>, String> {
    let mut result = BTreeSet::new();
    if workspace.join(".git").exists() {
        let out = Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
            .output();
        if let Ok(combined_out) = out {
            if combined_out.status.success() {
                for entry in combined_out.stdout.split(|&b| b == 0) {
                    if entry.is_empty() {
                        continue;
                    }
                    let rel = String::from_utf8_lossy(entry).to_string();
                    if is_internal_or_ignored_rel(&rel, workspace, state_dir) {
                        continue;
                    }
                    let full = workspace.join(&rel);
                    if let Ok(meta) = fs::symlink_metadata(&full) {
                        if !meta.is_dir() && meta.len() <= max_untracked_bytes {
                            result.insert(rel);
                        }
                    }
                }
                return Ok(result);
            }
        }
    }

    walk_non_git_dir(workspace, workspace, state_dir, max_untracked_bytes, &mut result)?;
    Ok(result)
}

fn walk_non_git_dir(
    root: &Path,
    dir: &Path,
    state_dir: &Path,
    max_bytes: u64,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("readdir {}: {e}", dir.display()))?;
    for ent in entries {
        let ent = ent.map_err(|e| format!("dirent: {e}"))?;
        let name = ent.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git"
                | ".vesper"
                | "node_modules"
                | "target"
                | ".venv"
                | "venv"
                | "__pycache__"
                | "build"
                | "dist"
        ) {
            continue;
        }
        let path = ent.path();
        if path == state_dir || path.starts_with(state_dir) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if let Ok(rel_p) = path.strip_prefix(root) {
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            if is_internal_or_ignored_rel(&rel, root, state_dir) {
                continue;
            }
            if meta.is_dir() {
                walk_non_git_dir(root, &path, state_dir, max_bytes, out)?;
            } else if meta.len() <= max_bytes {
                out.insert(rel);
            }
        }
    }
    Ok(())
}

/// Snapshot `<workspace>/.git/hooks` and `<workspace>/.git/config*` for `portable_tx_gate`
/// post-execution persistence enforcement.
fn collect_git_persistence_files(workspace: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let git_dir = workspace.join(".git");
    if !git_dir.is_dir() {
        return map;
    }
    if let Ok(entries) = fs::read_dir(&git_dir) {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name == "config" || name.starts_with("config.") {
                let p = ent.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_file() && meta.len() <= 524_288 {
                        if let Ok(bytes) = fs::read(&p) {
                            map.insert(format!(".git/{name}"), bytes);
                        }
                    }
                }
            }
        }
    }
    let hooks_dir = git_dir.join("hooks");
    if hooks_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&hooks_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                let p = ent.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if !meta.is_dir() && meta.len() <= 524_288 {
                        if let Ok(bytes) = fs::read(&p) {
                            map.insert(format!(".git/hooks/{name}"), bytes);
                        }
                    }
                }
            }
        }
    }
    map
}

fn check_and_restore_git_persistence(
    workspace: &Path,
    before: &BTreeMap<String, Vec<u8>>,
) -> Option<String> {
    let after = collect_git_persistence_files(workspace);
    if before == &after {
        return None;
    }
    let mut violated_target = String::from(".git/hooks");
    for k in after.keys() {
        if before.get(k) != after.get(k) {
            violated_target = k.clone();
            break;
        }
    }
    for k in before.keys() {
        if !after.contains_key(k) {
            violated_target = k.clone();
            break;
        }
    }

    // Remove newly planted persistence files and restore originals byte-for-byte.
    for k in after.keys() {
        if !before.contains_key(k) {
            let _ = fs::remove_file(workspace.join(k));
        }
    }
    for (k, bytes) in before {
        let target = workspace.join(k);
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&target, bytes);
    }
    Some(violated_target)
}

fn check_dependencies_valid(ledger: &LedgerFile, depends_on: &[String]) -> Result<u64, String> {
    let cur_gen = ledger.current_gen;
    for dep in depends_on {
        let trimmed = dep.trim();
        if trimmed.is_empty() || trimmed == "gen_0" || trimmed == "0" {
            continue;
        }
        let Some(dep_rec) = ledger.txs.get(trimmed) else {
            return Err(format!("unknown_dependency_tx={trimmed}"));
        };
        if !matches!(dep_rec.status.as_str(), "COMMITTED" | "COMMITTED_READONLY") {
            return Err(format!(
                "dependency_tx={} status={}",
                trimmed, dep_rec.status
            ));
        }
    }
    Ok(cur_gen)
}

pub fn execute_tx_run(raw_opts: &TxRunOptions) -> Result<i32, String> {
    let t0 = Instant::now();
    validate_tx_id_token(&raw_opts.tx_id)?;
    let tier = normalize_tier(&raw_opts.tier)?;
    let mut cmd_argv = raw_opts.cmd_argv.clone();
    if cmd_argv.first().is_some_and(|s| s == "--") {
        cmd_argv.remove(0);
    }
    if cmd_argv.is_empty() {
        return Err("vesper tx run requires a command after '--'".to_string());
    }

    ensure_no_symlink_components(&raw_opts.state_dir).map_err(|e| e.to_string())?;
    let workspace = resolve_for_seatbelt(&raw_opts.workspace);
    if !workspace.is_dir() {
        return Err(format!(
            "workspace directory does not exist: {}",
            workspace.display()
        ));
    }
    ensure_secure_dir(&raw_opts.state_dir).map_err(|e| format!("mkdir state_dir: {e}"))?;
    let state_dir = resolve_for_seatbelt(&raw_opts.state_dir);
    let cap_backend = active_vtx_cap_backend();

    let mut opts = raw_opts.clone();
    opts.tier = tier.clone();
    opts.workspace = workspace.clone();
    opts.state_dir = state_dir.clone();
    opts.cmd_argv = cmd_argv;

    // 1. Pre-flight lineage check under flock.
    let parent_gen = {
        let _lock = LedgerLock::acquire(&state_dir)?;
        let mut ledger = load_ledger(&state_dir)?;
        match check_dependencies_valid(&ledger, &opts.depends_on) {
            Ok(g) => g,
            Err(reason) => {
                let denial = CausalDenial::new("G7_STALE_LINEAGE", "commit_gate", &reason);
                let empty_sha = save_empty_or_msg_blob(&state_dir, &denial.format_line())?;
                let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let cur_gen = ledger.current_gen;
                record_tx(
                    &state_dir,
                    &mut ledger,
                    &opts,
                    "INVALIDATED_STALE_LINEAGE",
                    cap_backend,
                    75,
                    cur_gen,
                    cur_gen,
                    &[],
                    &[],
                    &[],
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    0,
                    &empty_sha,
                    0,
                    0,
                    elapsed_ms,
                    Some(&denial),
                )?;
                save_ledger(&state_dir, &ledger)?;
                emit_run_result(
                    &opts,
                    "INVALIDATED_STALE_LINEAGE",
                    cap_backend,
                    75,
                    elapsed_ms,
                    0.0,
                    0.0,
                    0.0,
                    ledger.current_gen,
                    ledger.current_gen,
                    0,
                    &[],
                    &[],
                    &[],
                    0,
                    &empty_sha,
                    0,
                    0,
                    true,
                    &denial.format_line(),
                    &[],
                    &[],
                    Some(&denial),
                )?;
                return Ok(75);
            }
        }
    };

    // 2. L1 stages on disk. Portable L0 keeps rollback pre-images in memory;
    // Seatbelt L0 denies writes at the kernel and needs neither.
    let stage_on_disk = tier == "L1";
    let need_preimages = stage_on_disk || cap_backend != "macos_seatbelt";
    let staging_tx_dir = state_dir.join("vtx").join("staging").join(&opts.tx_id);
    let staging_files_dir = staging_tx_dir.join("files");
    let mut pre_snapshots: BTreeMap<String, FileSnapshotMeta> = BTreeMap::new();
    let mut l0_preimages = BTreeMap::new();
    let mut stage_ms = 0.0;
    let pre_git_persist = if cap_backend != "macos_seatbelt" {
        collect_git_persistence_files(&workspace)
    } else {
        BTreeMap::new()
    };

    if need_preimages {
        let t_stage = Instant::now();
        if stage_on_disk {
            ensure_secure_dir(&staging_files_dir).map_err(|e| format!("mkdir staging: {e}"))?;
        }
        let manifest: Vec<String> =
            collect_active_manifest(&workspace, &state_dir, DEFAULT_MAX_UNTRACKED_BYTES)?
                .into_iter()
                .collect();

        let mut unique_parents: HashSet<PathBuf> = HashSet::new();
        if stage_on_disk {
            for rel in &manifest {
                if let Some(p) = staging_files_dir.join(rel).parent() {
                    if unique_parents.insert(p.to_path_buf()) {
                        fs::create_dir_all(p).map_err(|e| format!("mkdir stage parent: {e}"))?;
                    }
                }
            }
        }

        let stage_one = |rel: &String| -> Result<Option<(String, FileSnapshotMeta)>, String> {
            let src = workspace.join(rel);
            let meta = match fs::symlink_metadata(&src) {
                Ok(m) => m,
                Err(_) => return Ok(None),
            };
            let dst = staging_files_dir.join(rel);
            let _ = clone_path_cow(&src, &dst)?;
            let sha = sha256_file_hex(&src)?;
            Ok(Some((
                rel.clone(),
                FileSnapshotMeta {
                    mtime_sec: meta.mtime(),
                    mtime_nsec: meta.mtime_nsec(),
                    size: meta.len(),
                    mode: meta.mode(),
                    ino: meta.ino(),
                    sha256: sha,
                },
            )))
        };

        if !stage_on_disk {
            for rel in &manifest {
                let src = workspace.join(rel);
                let Ok(meta) = fs::symlink_metadata(&src) else {
                    continue;
                };
                let (preimage, sha256) = L0Preimage::read(&src, &meta)?;
                pre_snapshots.insert(
                    rel.clone(),
                    FileSnapshotMeta {
                        mtime_sec: meta.mtime(),
                        mtime_nsec: meta.mtime_nsec(),
                        size: meta.len(),
                        mode: meta.mode(),
                        ino: meta.ino(),
                        sha256,
                    },
                );
                l0_preimages.insert(rel.clone(), preimage);
            }
        } else if manifest.len() >= 96 {
            let workers = 4usize.min(manifest.len());
            let chunk_sz = manifest.len().div_ceil(workers);
            let batches: Result<Vec<Vec<(String, FileSnapshotMeta)>>, String> =
                std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(workers);
                    for chunk in manifest.chunks(chunk_sz) {
                        handles.push(s.spawn(move || {
                            let mut local = Vec::with_capacity(chunk.len());
                            for rel in chunk {
                                if let Some(item) = stage_one(rel)? {
                                    local.push(item);
                                }
                            }
                            Ok::<_, String>(local)
                        }));
                    }
                    let mut out = Vec::with_capacity(handles.len());
                    for h in handles {
                        out.push(
                            h.join()
                                .map_err(|_| "staging thread panicked".to_string())??,
                        );
                    }
                    Ok(out)
                });
            for batch in batches? {
                for (rel, snap) in batch {
                    pre_snapshots.insert(rel, snap);
                }
            }
        } else {
            for rel in &manifest {
                if let Some((r, snap)) = stage_one(rel)? {
                    pre_snapshots.insert(r, snap);
                }
            }
        }
        stage_ms = t_stage.elapsed().as_secs_f64() * 1000.0;
    }

    let spawn_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let spawn_ts = (spawn_dur.as_secs() as i64, spawn_dur.subsec_nanos() as i64);

    // 3. Spawn child command inside ephemeral Seatbelt capability envelope (or portable scratch env).
    let runtime_dir = state_dir.join("vtx").join("runtime");
    let scratch_dir = runtime_dir.join("scratch").join(&opts.tx_id);
    ensure_secure_dir(&scratch_dir).map_err(|e| format!("mkdir scratch: {e}"))?;
    let sbpl_path = runtime_dir.join("sbpl").join(format!("{}.sb", opts.tx_id));
    let sb_cfg = SandboxConfig {
        tx_id: opts.tx_id.clone(),
        tier: tier.clone(),
        workspace: workspace.clone(),
        state_dir: state_dir.clone(),
        scratch_dir: scratch_dir.clone(),
        sbpl_path: sbpl_path.clone(),
    };

    if cap_backend == "macos_seatbelt" {
        emit_sbpl_profile(&sb_cfg)?;
    }

    let capture = Mutex::new(StreamLogCapture::new(
        &state_dir,
        &opts.tx_id,
        opts.threshold_bytes,
    )?);

    let spawn_res = if cap_backend == "macos_seatbelt" {
        Command::new("/usr/bin/sandbox-exec")
            .arg("-f")
            .arg(&sbpl_path)
            .arg("--")
            .args(&opts.cmd_argv)
            .current_dir(&workspace)
            .env("TMPDIR", &scratch_dir)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    } else {
        Command::new(&opts.cmd_argv[0])
            .args(&opts.cmd_argv[1..])
            .current_dir(&workspace)
            .env("TMPDIR", &scratch_dir)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };

    let mut child = match spawn_res {
        Ok(c) => c,
        Err(err) => {
            let _ = fs::remove_dir_all(&scratch_dir);
            let _ = fs::remove_file(&sbpl_path);
            let _ = fs::remove_dir_all(&staging_tx_dir);
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            let msg = format!("error: failed to spawn {}: {err}", opts.cmd_argv[0]);
            if opts.as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "tx_id": opts.tx_id,
                        "tier": tier,
                        "cap_backend": cap_backend,
                        "exit_code": code,
                        "error": msg,
                    }))
                    .unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                eprintln!("{msg}");
            }
            return Ok(code);
        }
    };

    let mut out_pipe = child.stdout.take().ok_or("missing stdout pipe")?;
    let mut err_pipe = child.stderr.take().ok_or("missing stderr pipe")?;

    std::thread::scope(|s| {
        let cap_ref = &capture;
        let t_out = s.spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(n) = out_pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = cap_ref.lock() {
                    let _ = guard.push_chunk(&buf[..n], false);
                }
            }
        });
        let t_err = s.spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(n) = err_pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = cap_ref.lock() {
                    let _ = guard.push_chunk(&buf[..n], true);
                }
            }
        });
        let _ = t_out.join();
        let _ = t_err.join();
    });

    let wait_status = child.wait().map_err(|e| format!("wait child: {e}"))?;
    let mut exit_code = normalize_exit_status(wait_status);
    let _ = fs::remove_dir_all(&scratch_dir);
    let _ = fs::remove_file(&sbpl_path);

    let cap = capture
        .into_inner()
        .map_err(|_| "capture mutex poisoned".to_string())?;
    let total_bytes = cap.total_bytes;
    let total_lines = cap.total_lines;
    let saw_nul = cap.saw_nul;
    let small_stdout = cap.small_stdout.clone();
    let small_stderr = cap.small_stderr.clone();
    let head_lines = cap.head_lines.clone();
    let hard_anchors = cap.hard_anchors.clone();
    let warn_anchors = cap.warn_anchors.clone();
    let tail_lines = cap.tail_lines.clone();
    let saw_eperm = cap.saw_eperm;
    let err_snippet = if !small_stdout.is_empty() || !small_stderr.is_empty() {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&small_stdout),
            String::from_utf8_lossy(&small_stderr)
        )
    } else {
        cap.recent_err_snippet.clone()
    };
    let (blob_sha256, _blob_path) = cap.finalize(&state_dir)?;

    let mut causal_denial = if cap_backend == "macos_seatbelt" && (exit_code != 0 || saw_eperm) {
        diagnose_violation(&sb_cfg, &opts.cmd_argv, exit_code, saw_eperm, &err_snippet)
    } else {
        None
    };

    // 4. Post-Execution Commit Gate (`Delta` + `portable_tx_gate` guard + Blast-Radius + Undo Ring).
    let mut added: Vec<String> = Vec::new();
    let mut modified: Vec<String> = Vec::new();
    let mut deleted: Vec<String> = Vec::new();
    let mut pre_delta_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut post_delta_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut pre_modes: BTreeMap<String, u32> = BTreeMap::new();
    let mut commit_ms = 0.0;
    let mut rollback_ms = 0.0;
    let mut retained_undo_bytes: u64 = 0;
    let mut committed_gen = parent_gen;

    // Under portable_tx_gate, check & auto-revert unauthorized .git/hooks or .git/config persistence!
    if cap_backend != "macos_seatbelt" {
        if let Some(persist_target) =
            check_and_restore_git_persistence(&workspace, &pre_git_persist)
        {
            causal_denial = Some(CausalDenial::new(
                "G6_PERSIST",
                "portable_tx_gate",
                &persist_target,
            ));
            if exit_code == 0 {
                exit_code = 77;
            }
        }
    }

    if need_preimages {
        let t_commit = Instant::now();
        let post_manifest =
            collect_active_manifest(&workspace, &state_dir, DEFAULT_MAX_UNTRACKED_BYTES)?;

        for (rel, pre_meta) in &pre_snapshots {
            let full = workspace.join(rel);
            match fs::symlink_metadata(&full) {
                Err(_) => {
                    deleted.push(rel.clone());
                    pre_delta_hashes.insert(rel.clone(), pre_meta.sha256.clone());
                    pre_modes.insert(rel.clone(), pre_meta.mode & 0o7777);
                }
                Ok(post_meta) => {
                    let racily_clean = (pre_meta.mtime_sec, pre_meta.mtime_nsec) >= spawn_ts;
                    let unchanged_stat = !racily_clean
                        && post_meta.mtime() == pre_meta.mtime_sec
                        && post_meta.mtime_nsec() == pre_meta.mtime_nsec
                        && post_meta.len() == pre_meta.size
                        && post_meta.mode() == pre_meta.mode
                        && post_meta.ino() == pre_meta.ino;
                    if !unchanged_stat {
                        let post_sha = sha256_file_hex(&full)?;
                        if post_sha != pre_meta.sha256 {
                            modified.push(rel.clone());
                            pre_delta_hashes.insert(rel.clone(), pre_meta.sha256.clone());
                            post_delta_hashes.insert(rel.clone(), post_sha);
                            pre_modes.insert(rel.clone(), pre_meta.mode & 0o7777);
                        }
                    }
                }
            }
        }
        for rel in &post_manifest {
            if !pre_snapshots.contains_key(rel) {
                let full = workspace.join(rel);
                if let Ok(post_sha) = sha256_file_hex(&full) {
                    added.push(rel.clone());
                    post_delta_hashes.insert(rel.clone(), post_sha);
                }
            }
        }

        // In portable_tx_gate L0, any workspace write is unauthorized -> revert & deny!
        if tier == "L0" && (!added.is_empty() || !modified.is_empty() || !deleted.is_empty()) {
            let first_mut = added
                .first()
                .or_else(|| modified.first())
                .or_else(|| deleted.first())
                .cloned()
                .unwrap_or_else(|| "workspace".to_string());
            let t_rb = Instant::now();
            restore_l0_workspace(&workspace, &l0_preimages, &added, &modified, &deleted)?;
            rollback_ms += t_rb.elapsed().as_secs_f64() * 1000.0;
            added.clear();
            modified.clear();
            deleted.clear();
            pre_delta_hashes.clear();
            post_delta_hashes.clear();
            causal_denial = Some(CausalDenial::new(
                "G3_RO_WRITE",
                "portable_tx_gate",
                &first_mut,
            ));
            if exit_code == 0 {
                exit_code = 77;
            }
        }
        commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;
    }

    let tx_status: String;
    {
        let t_gate = Instant::now();
        let _lock = LedgerLock::acquire(&state_dir)?;
        let mut ledger = load_ledger(&state_dir)?;

        if let Err(stale_reason) = check_dependencies_valid(&ledger, &opts.depends_on) {
            if need_preimages && (!added.is_empty() || !modified.is_empty() || !deleted.is_empty()) {
                let t_rb = Instant::now();
                restore_workspace_to_pre(
                    &workspace,
                    &staging_files_dir,
                    &added,
                    &modified,
                    &deleted,
                )?;
                rollback_ms += t_rb.elapsed().as_secs_f64() * 1000.0;
                added.clear();
                modified.clear();
                deleted.clear();
                pre_delta_hashes.clear();
                post_delta_hashes.clear();
            }
            let _ = fs::remove_dir_all(&staging_tx_dir);
            tx_status = "INVALIDATED_STALE_LINEAGE".to_string();
            exit_code = 75;
            causal_denial = Some(CausalDenial::new(
                "G7_STALE_LINEAGE",
                "commit_gate",
                &stale_reason,
            ));
        } else if tier == "L1" && deleted.len() > opts.max_deletes {
            // Blast-Radius Auto-Breaker (`exit 70`)!
            let del_cnt = deleted.len();
            let t_rb = Instant::now();
            restore_workspace_to_pre(&workspace, &staging_files_dir, &added, &modified, &deleted)?;
            rollback_ms += t_rb.elapsed().as_secs_f64() * 1000.0;
            let _ = fs::remove_dir_all(&staging_tx_dir);
            tx_status = "ABORTED_BLAST_RADIUS".to_string();
            exit_code = 70;
            causal_denial = Some(CausalDenial::new(
                "G3_BLAST_RADIUS",
                "commit_gate",
                &format!("deleted_files(count={},max={})", del_cnt, opts.max_deletes),
            ));
        } else if causal_denial.is_some() {
            // Atomic rollback on capability denial so zero partial dirty mutations survive.
            if need_preimages && (!added.is_empty() || !modified.is_empty() || !deleted.is_empty()) {
                let t_rb = Instant::now();
                restore_workspace_to_pre(
                    &workspace,
                    &staging_files_dir,
                    &added,
                    &modified,
                    &deleted,
                )?;
                rollback_ms += t_rb.elapsed().as_secs_f64() * 1000.0;
                added.clear();
                modified.clear();
                deleted.clear();
                pre_delta_hashes.clear();
                post_delta_hashes.clear();
            }
            let _ = fs::remove_dir_all(&staging_tx_dir);
            tx_status = "DENIED_CAPABILITY".to_string();
            if exit_code == 0 {
                exit_code = 77;
            }
        } else if tier == "L0" {
            let _ = fs::remove_dir_all(&staging_tx_dir);
            tx_status = "COMMITTED_READONLY".to_string();
        } else {
            // Valid L1 Commit: prune untouched CoW pre-images to O(|Delta|) (`DAR = 1.0x`)!
            tx_status = "COMMITTED".to_string();
            let keep_pre: BTreeSet<&str> = modified
                .iter()
                .chain(deleted.iter())
                .map(String::as_str)
                .collect();

            if keep_pre.is_empty() {
                let _ = fs::remove_dir_all(&staging_tx_dir);
            } else {
                let mut to_unlink: Vec<PathBuf> = Vec::new();
                for (rel, meta) in &pre_snapshots {
                    if keep_pre.contains(rel.as_str()) {
                        retained_undo_bytes += meta.size;
                    } else {
                        to_unlink.push(staging_files_dir.join(rel));
                    }
                }
                if to_unlink.len() >= 96 {
                    let workers = 4usize;
                    let chunk_sz = to_unlink.len().div_ceil(workers);
                    std::thread::scope(|s| {
                        for chunk in to_unlink.chunks(chunk_sz) {
                            s.spawn(move || {
                                for p in chunk {
                                    let _ = fs::remove_file(p);
                                }
                            });
                        }
                    });
                } else {
                    for p in &to_unlink {
                        let _ = fs::remove_file(p);
                    }
                }
                prune_empty_dirs(&staging_files_dir);
            }

            if !added.is_empty() || !modified.is_empty() || !deleted.is_empty() {
                committed_gen = ledger.current_gen + 1;
                ledger.current_gen = committed_gen;
            } else {
                committed_gen = ledger.current_gen;
            }
        }

        let elapsed_so_far = t0.elapsed().as_secs_f64() * 1000.0;
        record_tx(
            &state_dir,
            &mut ledger,
            &opts,
            &tx_status,
            cap_backend,
            exit_code,
            parent_gen,
            committed_gen,
            &added,
            &modified,
            &deleted,
            &pre_delta_hashes,
            &post_delta_hashes,
            &pre_modes,
            retained_undo_bytes,
            &blob_sha256,
            total_bytes,
            total_lines,
            elapsed_so_far,
            causal_denial.as_ref(),
        )?;
        if tx_status == "COMMITTED" {
            enforce_undo_ring_quota(&state_dir, &mut ledger)?;
        }
        save_ledger(&state_dir, &ledger)?;
        commit_ms += t_gate.elapsed().as_secs_f64() * 1000.0;
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let should_fold = !saw_nul
        && (opts.force_fold
            || total_bytes > opts.threshold_bytes
            || total_lines > opts.threshold_lines
            || causal_denial.is_some()
            || matches!(
                tx_status.as_str(),
                "ABORTED_BLAST_RADIUS" | "INVALIDATED_STALE_LINEAGE" | "DENIED_CAPABILITY"
            ));

    let receipt_text = render_causal_receipt(&ReceiptParams {
        tx_id: &opts.tx_id,
        tier: &tier,
        status: &tx_status,
        cap_backend,
        exit_code,
        elapsed_ms,
        added: added.len(),
        modified: modified.len(),
        deleted: deleted.len(),
        log_bytes: total_bytes,
        total_lines,
        log_sha256: &blob_sha256,
        causal_denial: causal_denial.as_ref(),
        head_lines: &head_lines,
        hard_anchors: &hard_anchors,
        warn_anchors: &warn_anchors,
        tail_lines: &tail_lines,
    });

    let pre_count = if stage_on_disk { pre_snapshots.len() } else { 0 };

    emit_run_result(
        &opts,
        &tx_status,
        cap_backend,
        exit_code,
        elapsed_ms,
        stage_ms,
        commit_ms,
        rollback_ms,
        parent_gen,
        committed_gen,
        pre_count,
        &added,
        &modified,
        &deleted,
        retained_undo_bytes,
        &blob_sha256,
        total_bytes,
        total_lines,
        should_fold,
        &receipt_text,
        &small_stdout,
        &small_stderr,
        causal_denial.as_ref(),
    )?;

    Ok(exit_code)
}

#[allow(clippy::too_many_arguments)]
fn emit_run_result(
    opts: &TxRunOptions,
    tx_status: &str,
    cap_backend: &str,
    exit_code: i32,
    elapsed_ms: f64,
    stage_ms: f64,
    commit_ms: f64,
    rollback_ms: f64,
    parent_gen: u64,
    committed_gen: u64,
    pre_snapshot_count: usize,
    added: &[String],
    modified: &[String],
    deleted: &[String],
    retained_undo_bytes: u64,
    blob_sha256: &str,
    raw_bytes: usize,
    raw_lines: usize,
    folded: bool,
    receipt_text: &str,
    small_stdout: &[u8],
    small_stderr: &[u8],
    causal_denial: Option<&CausalDenial>,
) -> Result<(), String> {
    if opts.as_json {
        let returned_bytes = if folded {
            receipt_text.len()
        } else {
            raw_bytes
        };
        let denial_val = causal_denial.map(|d| {
            json!({
                "rule": d.rule,
                "proc": d.proc_name,
                "target": d.target,
                "remediation": d.remediation,
                "retry_same_path": 0,
                "line": d.format_line(),
            })
        });
        let doc = json!({
            "ok": exit_code == 0 && matches!(tx_status, "COMMITTED" | "COMMITTED_READONLY"),
            "schema_version": "1.0",
            "tx_id": opts.tx_id,
            "tier": opts.tier,
            "status": tx_status,
            "cap_backend": cap_backend,
            "exit_code": exit_code,
            "workspace": opts.workspace.to_string_lossy(),
            "parent_gen": parent_gen,
            "gen": committed_gen,
            "depends_on": opts.depends_on,
            "delta": {
                "created": added,
                "modified": modified,
                "deleted": deleted,
                "created_count": added.len(),
                "modified_count": modified.len(),
                "deleted_count": deleted.len(),
            },
            "pre_snapshot_count": pre_snapshot_count,
            "retained_undo_bytes": retained_undo_bytes,
            "folded": folded,
            "blob_sha256": blob_sha256,
            "raw_bytes": raw_bytes,
            "raw_lines": raw_lines,
            "returned_bytes": returned_bytes,
            "receipt": receipt_text,
            "causal_denial": denial_val,
            "timing_ms": {
                "total_ms": round3(elapsed_ms),
                "stage_ms": round3(stage_ms),
                "commit_ms": round3(commit_ms),
                "rollback_ms": round3(rollback_ms),
            }
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        );
        return Ok(());
    }

    if folded {
        io::stdout()
            .write_all(receipt_text.as_bytes())
            .map_err(|e| format!("stdout write: {e}"))?;
        let _ = io::stdout().flush();
    } else if !small_stdout.is_empty() || !small_stderr.is_empty() {
        if !small_stdout.is_empty() {
            io::stdout()
                .write_all(small_stdout)
                .map_err(|e| format!("stdout write: {e}"))?;
            let _ = io::stdout().flush();
        }
        if !small_stderr.is_empty() {
            io::stderr()
                .write_all(small_stderr)
                .map_err(|e| format!("stderr write: {e}"))?;
            let _ = io::stderr().flush();
        }
    } else if raw_bytes > 0 {
        let recalled =
            recall_unified_cas_blob(&opts.state_dir, blob_sha256, None, None, 0, false)?;
        io::stdout()
            .write_all(&recalled.stdout_bytes)
            .map_err(|e| format!("stdout write: {e}"))?;
        let _ = io::stdout().flush();
    }
    Ok(())
}

fn save_empty_or_msg_blob(state_dir: &Path, msg: &str) -> Result<String, String> {
    let data = format!("{msg}\n");
    let mut h = Sha256::new();
    h.update(data.as_bytes());
    let sha = hex::encode(h.finalize());
    let shard = state_dir.join("blobs").join("sha256").join(&sha[..2]);
    ensure_secure_dir(&state_dir.join("blobs").join("sha256")).map_err(|e| e.to_string())?;
    ensure_secure_dir(&shard).map_err(|e| e.to_string())?;
    let blob_p = shard.join(&sha);
    if !blob_p.is_file() {
        atomic_write_0600(&blob_p, data.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(sha)
}

#[allow(clippy::too_many_arguments)]
fn record_tx(
    state_dir: &Path,
    ledger: &mut LedgerFile,
    opts: &TxRunOptions,
    status: &str,
    cap_backend: &str,
    exit_code: i32,
    parent_gen: u64,
    gen: u64,
    added: &[String],
    modified: &[String],
    deleted: &[String],
    pre_sha256: &BTreeMap<String, String>,
    post_sha256: &BTreeMap<String, String>,
    pre_modes: &BTreeMap<String, u32>,
    retained_undo_bytes: u64,
    blob_sha256: &str,
    raw_bytes: usize,
    raw_lines: usize,
    elapsed_ms: f64,
    causal_denial: Option<&CausalDenial>,
) -> Result<(), String> {
    let created_ms = now_epoch_ms();
    let ws_str = opts.workspace.to_string_lossy().to_string();

    let detail = TxDetailRecord {
        schema_version: "1.0".to_string(),
        tx_id: opts.tx_id.clone(),
        tier: opts.tier.clone(),
        status: status.to_string(),
        cap_backend: cap_backend.to_string(),
        exit_code,
        workspace: ws_str.clone(),
        command: opts.cmd_argv.clone(),
        parent_gen,
        gen,
        depends_on: opts.depends_on.clone(),
        added: added.to_vec(),
        modified: modified.to_vec(),
        deleted: deleted.to_vec(),
        pre_sha256: pre_sha256.clone(),
        post_sha256: post_sha256.clone(),
        pre_modes: pre_modes.clone(),
        retained_undo_bytes,
        blob_sha256: blob_sha256.to_string(),
        raw_bytes,
        raw_lines,
        elapsed_ms: round3(elapsed_ms),
        created_ms,
        causal_denial: causal_denial.cloned(),
    };
    save_tx_detail(state_dir, &detail)?;

    let summary = LedgerTxSummary {
        tx_id: opts.tx_id.clone(),
        tier: opts.tier.clone(),
        status: status.to_string(),
        cap_backend: cap_backend.to_string(),
        exit_code,
        workspace: ws_str,
        parent_gen,
        gen,
        depends_on: opts.depends_on.clone(),
        created_count: added.len(),
        modified_count: modified.len(),
        deleted_count: deleted.len(),
        retained_undo_bytes,
        blob_sha256: blob_sha256.to_string(),
        raw_bytes,
        raw_lines,
        created_ms,
    };

    if !ledger.txs.contains_key(&opts.tx_id) {
        ledger.tx_order.push(opts.tx_id.clone());
    }
    ledger.txs.insert(opts.tx_id.clone(), summary);

    if status == "COMMITTED" && (retained_undo_bytes > 0 || !added.is_empty()) {
        ledger.undo_ring.retain(|x| x != &opts.tx_id);
        ledger.undo_ring.push(opts.tx_id.clone());
    }
    Ok(())
}

fn enforce_undo_ring_quota(state_dir: &Path, ledger: &mut LedgerFile) -> Result<(), String> {
    let mut total_bytes: u64 = ledger
        .undo_ring
        .iter()
        .filter_map(|id| ledger.txs.get(id).map(|t| t.retained_undo_bytes))
        .sum();

    while ledger.undo_ring.len() > MAX_UNDO_TXS || total_bytes > MAX_UNDO_BYTES {
        if ledger.undo_ring.is_empty() {
            break;
        }
        let evicted = ledger.undo_ring.remove(0);
        let staging_dir = state_dir.join("vtx").join("staging").join(&evicted);
        let _ = fs::remove_dir_all(&staging_dir);
        if let Some(t) = ledger.txs.get_mut(&evicted) {
            total_bytes = total_bytes.saturating_sub(t.retained_undo_bytes);
            t.retained_undo_bytes = 0;
        }
    }
    Ok(())
}

enum L0Preimage {
    Regular { data: Vec<u8>, mode: u32 },
    Symlink(PathBuf),
}

impl L0Preimage {
    fn read(path: &Path, meta: &fs::Metadata) -> Result<(Self, String), String> {
        if meta.file_type().is_symlink() {
            let target = fs::read_link(path).map_err(|err| format!("readlink {}: {err}", path.display()))?;
            let mut hasher = Sha256::new();
            hasher.update(b"symlink:");
            hasher.update(target.to_string_lossy().as_bytes());
            Ok((Self::Symlink(target), hex::encode(hasher.finalize())))
        } else if meta.is_file() {
            let file = vesper_core::fs_safe::open_read_nofollow(path)
                .map_err(|err| format!("read L0 pre-image {}: {err}", path.display()))?;
            let mut data = Vec::new();
            file.take(DEFAULT_MAX_UNTRACKED_BYTES + 1)
                .read_to_end(&mut data)
                .map_err(|err| format!("read L0 pre-image {}: {err}", path.display()))?;
            if data.len() as u64 > DEFAULT_MAX_UNTRACKED_BYTES {
                return Err(format!("L0 pre-image grew beyond the managed size limit: {}", path.display()));
            }
            let sha = hex::encode(Sha256::digest(&data));
            Ok((Self::Regular { data, mode: meta.mode() & 0o7777 }, sha))
        } else {
            Err(format!("cannot protect non-regular L0 path: {}", path.display()))
        }
    }
}

fn restore_l0_workspace(
    workspace: &Path,
    preimages: &BTreeMap<String, L0Preimage>,
    added: &[String],
    modified: &[String],
    deleted: &[String],
) -> Result<(), String> {
    let unlink = |path: &Path| match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("remove {}: {err}", path.display())),
    };
    for rel in added {
        let full = workspace.join(rel);
        unlink(&full)?;
        cleanup_empty_ancestors(workspace, full.parent());
    }
    for rel in modified.iter().chain(deleted) {
        let full = workspace.join(rel);
        let parent = full.parent().ok_or_else(|| format!("missing parent for {rel}"))?;
        ensure_no_symlink_components(parent).map_err(|err| err.to_string())?;
        match &preimages[rel] {
            L0Preimage::Regular { data, mode } => {
                if fs::symlink_metadata(&full).is_ok_and(|meta| meta.file_type().is_symlink()) {
                    unlink(&full)?;
                }
                atomic_write_0600(&full, data).map_err(|err| err.to_string())?;
                fs::set_permissions(&full, fs::Permissions::from_mode(*mode))
                    .map_err(|err| format!("restore permissions for {rel}: {err}"))?;
            }
            L0Preimage::Symlink(target) => {
                fs::create_dir_all(parent).map_err(|err| format!("restore parent for {rel}: {err}"))?;
                unlink(&full)?;
                std::os::unix::fs::symlink(target, &full)
                    .map_err(|err| format!("restore symlink {rel}: {err}"))?;
            }
        }
    }
    Ok(())
}

fn restore_workspace_to_pre(
    workspace: &Path,
    staging_files_dir: &Path,
    added: &[String],
    modified: &[String],
    deleted: &[String],
) -> Result<(), String> {
    for rel in added {
        let full = workspace.join(rel);
        let _ = fs::remove_file(&full);
        cleanup_empty_ancestors(workspace, full.parent());
    }
    let to_restore: Vec<&String> = modified.iter().chain(deleted.iter()).collect();
    let mut unique_parents: HashSet<PathBuf> = HashSet::new();
    for rel in &to_restore {
        if let Some(p) = workspace.join(rel).parent() {
            if unique_parents.insert(p.to_path_buf()) {
                fs::create_dir_all(p).map_err(|e| format!("mkdir restore sub: {e}"))?;
            }
        }
    }
    if to_restore.len() >= 64 {
        let workers = 4usize.min(to_restore.len());
        let chunk_sz = to_restore.len().div_ceil(workers);
        std::thread::scope(|s| -> Result<(), String> {
            let mut handles = Vec::with_capacity(workers);
            for chunk in to_restore.chunks(chunk_sz) {
                handles.push(s.spawn(move || {
                    for rel in chunk {
                        let staged = staging_files_dir.join(rel);
                        let dst = workspace.join(rel);
                        if fs::symlink_metadata(&staged).is_ok() {
                            clone_path_cow(&staged, &dst)?;
                        }
                    }
                    Ok::<_, String>(())
                }));
            }
            for h in handles {
                h.join()
                    .map_err(|_| "restore thread panicked".to_string())??;
            }
            Ok(())
        })?;
    } else {
        for rel in to_restore {
            let staged = staging_files_dir.join(rel);
            let dst = workspace.join(rel);
            if fs::symlink_metadata(&staged).is_ok() {
                clone_path_cow(&staged, &dst)?;
            }
        }
    }
    Ok(())
}

fn cleanup_empty_ancestors(stop_at: &Path, mut cur: Option<&Path>) {
    while let Some(dir) = cur {
        if dir == stop_at || !dir.starts_with(stop_at) {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn prune_empty_dirs(root: &Path) {
    if let Ok(entries) = fs::read_dir(root) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() {
                prune_empty_dirs(&p);
                let _ = fs::remove_dir(&p);
            }
        }
    }
}

fn normalize_exit_status(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConflictDetail {
    pub file: String,
    pub conflict_kind: String,
    pub pre_sha256: Option<String>,
    pub tx_post_sha256: Option<String>,
    pub current_sha256: Option<String>,
    pub pre_image_path: Option<String>,
    pub added_lines_vs_pre: usize,
    pub removed_lines_vs_pre: usize,
    pub diff_summary: String,
}

pub struct TxUndoOptions {
    pub tx_id: String,
    pub state_dir: PathBuf,
    pub workspace_override: Option<PathBuf>,
    pub dry_run: bool,
    pub verify_cmd: Option<String>,
    pub force: bool,
    pub as_json: bool,
}

fn build_bounded_diff_summary(
    rel: &str,
    pre_bytes: Option<&[u8]>,
    cur_bytes: Option<&[u8]>,
) -> (usize, usize, String) {
    let pre_txt = pre_bytes.map(|b| String::from_utf8_lossy(b).into_owned());
    let cur_txt = cur_bytes.map(|b| String::from_utf8_lossy(b).into_owned());
    let pre_lines: Vec<&str> = pre_txt
        .as_deref()
        .map(|s| s.lines().collect())
        .unwrap_or_default();
    let cur_lines: Vec<&str> = cur_txt
        .as_deref()
        .map(|s| s.lines().collect())
        .unwrap_or_default();

    let pre_set: BTreeSet<&str> = pre_lines.iter().copied().collect();
    let cur_set: BTreeSet<&str> = cur_lines.iter().copied().collect();
    let removed: Vec<&str> = pre_lines
        .iter()
        .copied()
        .filter(|l| !cur_set.contains(l))
        .collect();
    let added: Vec<&str> = cur_lines
        .iter()
        .copied()
        .filter(|l| !pre_set.contains(l))
        .collect();

    let mut out = format!("--- pre/{rel}\n+++ disk/{rel}\n");
    for l in removed.iter().take(10) {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("-{}\n", truncate_line(l, 120)));
    }
    if removed.len() > 10 {
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("... ({} more removed line(s))\n", removed.len() - 10),
        );
    }
    for l in added.iter().take(10) {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("+{}\n", truncate_line(l, 120)));
    }
    if added.len() > 10 {
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("... ({} more added line(s))\n", added.len() - 10),
        );
    }
    if out.len() > 1600 {
        let mut cut = 1596;
        while !out.is_char_boundary(cut) && cut > 0 {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("...\n");
    }
    (added.len(), removed.len(), out)
}

fn truncate_line(s: &str, max_b: usize) -> &str {
    if s.len() <= max_b {
        return s;
    }
    let mut c = max_b;
    while !s.is_char_boundary(c) && c > 0 {
        c -= 1;
    }
    &s[..c]
}

/// Selective `vesper tx undo <tx_id>` with `19+1` MVCC human-edit preservation, `--dry-run`,
/// conflict baseline & diff disclosure, transitive `--depends-on` lineage invalidation, and
/// `--verify-cmd` `deliverable_ready` gate (`exit 76` on verification failure).
pub fn execute_tx_undo(opts: &TxUndoOptions) -> Result<i32, String> {
    let t0 = Instant::now();
    ensure_no_symlink_components(&opts.state_dir).map_err(|e| e.to_string())?;
    if !opts.state_dir.exists() {
        return Err(format!(
            "state directory does not exist: {}",
            opts.state_dir.display()
        ));
    }
    let state_dir = resolve_for_seatbelt(&opts.state_dir);

    let (
        workspace,
        status_out,
        predicted_status,
        reverted_files,
        conflicts,
        invalidated_downstream,
        new_gen,
    ) = {
        let _lock = LedgerLock::open(&state_dir, opts.dry_run)?;
        let mut detail = load_tx_detail(&state_dir, &opts.tx_id)?;
        if matches!(detail.status.as_str(), "UNDONE" | "UNDONE_PARTIAL_MVCC")
            && !opts.force
            && !opts.dry_run
        {
            return Err(format!(
                "transaction {} was already undone (status={})",
                opts.tx_id, detail.status
            ));
        }
        if detail.tier == "L0" {
            return Err(format!(
                "transaction {} is tier L0 (read-only) with 0 mutations to undo",
                opts.tx_id
            ));
        }
        if !matches!(
            detail.status.as_str(),
            "COMMITTED" | "UNDONE_PARTIAL_MVCC" | "UNDONE"
        ) {
            return Err(format!(
                "cannot undo transaction {} with status={}",
                opts.tx_id, detail.status
            ));
        }

        let workspace = opts
            .workspace_override
            .as_ref()
            .map(|p| resolve_for_seatbelt(p))
            .unwrap_or_else(|| PathBuf::from(&detail.workspace));
        let staging_files_dir = state_dir
            .join("vtx")
            .join("staging")
            .join(&opts.tx_id)
            .join("files");
        let conflicts_dir = state_dir.join("vtx").join("conflicts").join(&opts.tx_id);

        let mut reverted_files: Vec<String> = Vec::new();
        let mut conflicts: Vec<ConflictDetail> = Vec::new();

        // 1. Evaluate `modified` files (`current_disk_sha256 == tx.post_sha256`).
        for rel in &detail.modified {
            let full = workspace.join(rel);
            let expected_post = detail.post_sha256.get(rel).cloned().unwrap_or_default();
            let pre_sha = detail.pre_sha256.get(rel).cloned();
            let cur_sha_opt = if fs::symlink_metadata(&full).is_ok() {
                sha256_file_hex(&full).ok()
            } else {
                None
            };
            let staged = staging_files_dir.join(rel);

            if !opts.force && cur_sha_opt.as_deref() != Some(expected_post.as_str()) {
                let pre_bytes = fs::read(&staged).ok();
                let cur_bytes = fs::read(&full).ok();
                let (add_ln, rem_ln, diff_sum) = build_bounded_diff_summary(
                    rel,
                    pre_bytes.as_deref(),
                    cur_bytes.as_deref(),
                );
                let preserved_pre_path = if !opts.dry_run && fs::symlink_metadata(&staged).is_ok() {
                    let cp_dst = conflicts_dir.join(rel);
                    if let Some(p) = cp_dst.parent() {
                        let _ = ensure_secure_dir(&conflicts_dir);
                        let _ = fs::create_dir_all(p);
                    }
                    let _ = clone_path_cow(&staged, &cp_dst);
                    let _ = fs::set_permissions(&cp_dst, fs::Permissions::from_mode(0o600));
                    Some(cp_dst.to_string_lossy().to_string())
                } else if fs::symlink_metadata(&staged).is_ok() {
                    Some(staged.to_string_lossy().to_string())
                } else {
                    None
                };

                conflicts.push(ConflictDetail {
                    file: rel.clone(),
                    conflict_kind: if cur_sha_opt.is_some() {
                        "modified_after_tx".to_string()
                    } else {
                        "deleted_after_tx".to_string()
                    },
                    pre_sha256: pre_sha,
                    tx_post_sha256: Some(expected_post),
                    current_sha256: cur_sha_opt,
                    pre_image_path: preserved_pre_path,
                    added_lines_vs_pre: add_ln,
                    removed_lines_vs_pre: rem_ln,
                    diff_summary: diff_sum,
                });
                continue;
            }

            if fs::symlink_metadata(&staged).is_err() {
                return Err(format!("undo pre-image evicted or missing for {rel}"));
            }
            if !opts.dry_run {
                clone_path_cow(&staged, &full)?;
                if let Some(&orig_mode) = detail.pre_modes.get(rel) {
                    if orig_mode != 0 && !fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink()) {
                        let _ = fs::set_permissions(&full, fs::Permissions::from_mode(orig_mode));
                    }
                }
                if let Some(ref exp_pre) = pre_sha {
                    let restored_sha = sha256_file_hex(&full)?;
                    if &restored_sha != exp_pre {
                        return Err(format!(
                            "post-undo SHA-256 verification failed for {rel}: expected {exp_pre}, got {restored_sha}"
                        ));
                    }
                }
            }
            reverted_files.push(rel.clone());
        }

        // 2. Evaluate `deleted` files (protect if recreated externally after `tx`).
        for rel in &detail.deleted {
            let full = workspace.join(rel);
            let pre_sha = detail.pre_sha256.get(rel).cloned();
            let staged = staging_files_dir.join(rel);

            if !opts.force && fs::symlink_metadata(&full).is_ok() {
                let cur_sha_opt = sha256_file_hex(&full).ok();
                let pre_bytes = fs::read(&staged).ok();
                let cur_bytes = fs::read(&full).ok();
                let (add_ln, rem_ln, diff_sum) = build_bounded_diff_summary(
                    rel,
                    pre_bytes.as_deref(),
                    cur_bytes.as_deref(),
                );
                let preserved_pre_path = if !opts.dry_run && fs::symlink_metadata(&staged).is_ok() {
                    let cp_dst = conflicts_dir.join(rel);
                    if let Some(p) = cp_dst.parent() {
                        let _ = ensure_secure_dir(&conflicts_dir);
                        let _ = fs::create_dir_all(p);
                    }
                    let _ = clone_path_cow(&staged, &cp_dst);
                    let _ = fs::set_permissions(&cp_dst, fs::Permissions::from_mode(0o600));
                    Some(cp_dst.to_string_lossy().to_string())
                } else if fs::symlink_metadata(&staged).is_ok() {
                    Some(staged.to_string_lossy().to_string())
                } else {
                    None
                };

                conflicts.push(ConflictDetail {
                    file: rel.clone(),
                    conflict_kind: "recreated_after_tx".to_string(),
                    pre_sha256: pre_sha,
                    tx_post_sha256: None,
                    current_sha256: cur_sha_opt,
                    pre_image_path: preserved_pre_path,
                    added_lines_vs_pre: add_ln,
                    removed_lines_vs_pre: rem_ln,
                    diff_summary: diff_sum,
                });
                continue;
            }

            if fs::symlink_metadata(&staged).is_err() {
                return Err(format!("undo pre-image evicted or missing for {rel}"));
            }
            if !opts.dry_run {
                clone_path_cow(&staged, &full)?;
                if let Some(&orig_mode) = detail.pre_modes.get(rel) {
                    if orig_mode != 0 && !fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink()) {
                        let _ = fs::set_permissions(&full, fs::Permissions::from_mode(orig_mode));
                    }
                }
                if let Some(ref exp_pre) = pre_sha {
                    let restored_sha = sha256_file_hex(&full)?;
                    if &restored_sha != exp_pre {
                        return Err(format!(
                            "post-undo SHA-256 verification failed for {rel}: expected {exp_pre}, got {restored_sha}"
                        ));
                    }
                }
            }
            reverted_files.push(rel.clone());
        }

        // 3. Evaluate `added` files (unlink only if unmodified since `tx`!).
        for rel in &detail.added {
            let full = workspace.join(rel);
            if fs::symlink_metadata(&full).is_ok() {
                let expected_post = detail.post_sha256.get(rel).cloned().unwrap_or_default();
                let cur_sha_opt = sha256_file_hex(&full).ok();
                if !opts.force && cur_sha_opt.as_deref() != Some(expected_post.as_str()) {
                    let cur_bytes = fs::read(&full).ok();
                    let (add_ln, rem_ln, diff_sum) =
                        build_bounded_diff_summary(rel, None, cur_bytes.as_deref());
                    conflicts.push(ConflictDetail {
                        file: rel.clone(),
                        conflict_kind: "added_then_edited_after_tx".to_string(),
                        pre_sha256: None,
                        tx_post_sha256: Some(expected_post),
                        current_sha256: cur_sha_opt,
                        pre_image_path: None,
                        added_lines_vs_pre: add_ln,
                        removed_lines_vs_pre: rem_ln,
                        diff_summary: diff_sum,
                    });
                    continue;
                }
                if !opts.dry_run {
                    fs::remove_file(&full).map_err(|e| format!("remove added {rel}: {e}"))?;
                    cleanup_empty_ancestors(&workspace, full.parent());
                }
                reverted_files.push(rel.clone());
            } else {
                reverted_files.push(rel.clone());
            }
        }

        let predicted_status = if conflicts.is_empty() {
            "UNDONE".to_string()
        } else {
            "UNDONE_PARTIAL_MVCC".to_string()
        };

        let mut ledger = load_ledger(&state_dir)?;
        let mut invalidated_downstream: Vec<String> = Vec::new();
        let mut invalidated_set: BTreeSet<String> = BTreeSet::new();
        invalidated_set.insert(opts.tx_id.clone());

        // Compute transitive downstream invalidations across `--depends-on` edges.
        loop {
            let mut changed = false;
            for (cand_id, cand_sum) in &ledger.txs {
                if invalidated_set.contains(cand_id) {
                    continue;
                }
                if cand_sum
                    .depends_on
                    .iter()
                    .any(|d| invalidated_set.contains(d))
                {
                    invalidated_set.insert(cand_id.clone());
                    invalidated_downstream.push(cand_id.clone());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let (status_out, new_gen) = if opts.dry_run {
            let st = if conflicts.is_empty() {
                "DRY_RUN_CLEAN".to_string()
            } else {
                "DRY_RUN_CONFLICT_PREVIEW".to_string()
            };
            (st, ledger.current_gen)
        } else {
            let next_g = ledger.current_gen + 1;
            ledger.current_gen = next_g;
            if let Some(target_sum) = ledger.txs.get_mut(&opts.tx_id) {
                target_sum.status = predicted_status.clone();
            }
            detail.status = predicted_status.clone();
            save_tx_detail(&state_dir, &detail)?;

            for inv_id in &invalidated_downstream {
                if let Some(s) = ledger.txs.get_mut(inv_id) {
                    s.status = "INVALIDATED_STALE_LINEAGE".to_string();
                }
                if let Ok(mut inv_detail) = load_tx_detail(&state_dir, inv_id) {
                    inv_detail.status = "INVALIDATED_STALE_LINEAGE".to_string();
                    let _ = save_tx_detail(&state_dir, &inv_detail);
                }
            }
            save_ledger(&state_dir, &ledger)?;
            (predicted_status.clone(), next_g)
        };

        (
            workspace,
            status_out,
            predicted_status,
            reverted_files,
            conflicts,
            invalidated_downstream,
            new_gen,
        )
    };

    // 4. Optional post-undo project check (`--verify-cmd <shell_cmd>`) outside ledger lock.
    let mut verification_status = "not_run".to_string();
    let mut verify_exit_code: Option<i32> = None;
    let mut verify_output: Option<String> = None;

    if !opts.dry_run {
        if let Some(ref vcmd) = opts.verify_cmd {
            let vout = Command::new("/bin/sh")
                .arg("-c")
                .arg(vcmd)
                .current_dir(&workspace)
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .output()
                .map_err(|e| format!("failed to run --verify-cmd: {e}"))?;
            let vrc = normalize_exit_status(vout.status);
            verify_exit_code = Some(vrc);
            verification_status = if vrc == 0 {
                "passed".to_string()
            } else {
                "failed".to_string()
            };
            let mut combined = String::from_utf8_lossy(&vout.stdout).into_owned();
            if !vout.stderr.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&String::from_utf8_lossy(&vout.stderr));
            }
            if combined.len() > 1600 {
                let mut cut = 1596;
                while !combined.is_char_boundary(cut) && cut > 0 {
                    cut -= 1;
                }
                combined.truncate(cut);
                combined.push_str("...\n");
            }
            verify_output = Some(combined);
        }
    }

    let reverted_count = reverted_files.len();
    let conflict_count = conflicts.len();
    let review_required = conflict_count > 0;
    let cross_file_review_needed = conflict_count > 0 && reverted_count > 0;
    let deliverable_ready =
        !opts.dry_run && conflict_count == 0 && verification_status == "passed";

    let summary = if opts.dry_run {
        if conflict_count > 0 {
            format!(
                "Dry-run preview: {} file(s) would revert, {} conflict{} would be preserved for review",
                reverted_count,
                conflict_count,
                if conflict_count == 1 { "" } else { "s" }
            )
        } else {
            format!(
                "Dry-run preview: {} file(s) would revert cleanly, 0 conflicts",
                reverted_count
            )
        }
    } else if conflict_count > 0 {
        format!(
            "Partial undo: {} file(s) reverted, {} conflict{} preserved for review",
            reverted_count,
            conflict_count,
            if conflict_count == 1 { "" } else { "s" }
        )
    } else {
        format!(
            "Clean undo: {} file(s) reverted, 0 conflicts",
            reverted_count
        )
    };

    let conflict_files: Vec<String> = conflicts.iter().map(|c| c.file.clone()).collect();
    let elapsed_ms = round3(t0.elapsed().as_secs_f64() * 1000.0);
    let rc = if verification_status == "failed" {
        76
    } else {
        0
    };

    if opts.as_json {
        let doc = json!({
            "ok": rc == 0,
            "schema_version": "1.0",
            "tx_id": opts.tx_id,
            "dry_run": opts.dry_run,
            "status": status_out,
            "predicted_status": predicted_status,
            "summary": summary,
            "reverted_count": reverted_count,
            "conflict_count": conflict_count,
            "review_required": review_required,
            "cross_file_review_needed": cross_file_review_needed,
            "verification_status": verification_status,
            "verify_exit_code": verify_exit_code,
            "verify_output": verify_output,
            "deliverable_ready": deliverable_ready,
            "new_gen": new_gen,
            "elapsed_ms": elapsed_ms,
            "reverted_files": if opts.dry_run { Vec::<String>::new() } else { reverted_files.clone() },
            "would_revert": reverted_files,
            "mvcc_conflict_protected": conflict_files,
            "would_preserve_conflicts": conflict_files,
            "conflicts": conflicts,
            "invalidated_downstream_txs": invalidated_downstream,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "[VTX_UNDO] tx={} status={} reverted={} conflicts={} review_required={} verification={} deliverable_ready={}",
            opts.tx_id,
            status_out,
            reverted_count,
            conflict_count,
            review_required,
            verification_status,
            deliverable_ready
        );
        println!("  {summary}");
        if !invalidated_downstream.is_empty() {
            println!(
                "  Invalidated downstream lineage: {}",
                invalidated_downstream.join(", ")
            );
        }
        for c in &conflicts {
            println!(
                "  [MVCC_CONFLICT_PROTECTED] {} ({}) pre={} current={} baseline={}",
                c.file,
                c.conflict_kind,
                c.pre_sha256.as_deref().unwrap_or("none"),
                c.current_sha256.as_deref().unwrap_or("missing"),
                c.pre_image_path.as_deref().unwrap_or("none")
            );
            for dl in c.diff_summary.lines() {
                println!("    {dl}");
            }
        }
        if let Some(ref vout) = verify_output {
            if verification_status == "failed" {
                println!(
                    "  [VERIFY_CMD_FAILED] exit={}: {}",
                    verify_exit_code.unwrap_or(1),
                    vout.trim()
                );
            }
        }
    }

    Ok(rc)
}

pub struct TxReadOptions {
    pub tx_or_sha: String,
    pub state_dir: PathBuf,
    pub lines: Option<String>,
    pub grep: Option<String>,
    pub max_bytes: usize,
    pub verify: bool,
    pub as_json: bool,
}

fn parse_lines_spec(spec: &str) -> Result<(usize, usize), String> {
    let trimmed = spec.trim();
    if let Some((l, r)) = trimmed.split_once(':').or_else(|| trimmed.split_once('-')) {
        let start = if l.trim().is_empty() {
            1
        } else {
            l.trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid start line in {spec:?}"))?
        };
        let end = if r.trim().is_empty() {
            usize::MAX
        } else {
            r.trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid end line in {spec:?}"))?
        };
        if start == 0 || end < start {
            return Err(format!(
                "invalid line range {spec:?}; expected 1 <= START <= END"
            ));
        }
        Ok((start, end))
    } else {
        let single = trimmed
            .parse::<usize>()
            .map_err(|_| format!("invalid --lines {spec:?}; expected START:END"))?;
        if single == 0 {
            return Err("line numbers are 1-based".to_string());
        }
        Ok((single, single))
    }
}

pub fn execute_tx_read(opts: &TxReadOptions) -> Result<i32, String> {
    let t0 = Instant::now();
    ensure_no_symlink_components(&opts.state_dir).map_err(|e| e.to_string())?;
    let lines_range = opts.lines.as_deref().map(parse_lines_spec).transpose()?;

    let (tx_id_opt, blob_sha) = if validate_sha256_digest(&opts.tx_or_sha).is_ok() {
        (None, opts.tx_or_sha.clone())
    } else {
        let detail = load_tx_detail(&opts.state_dir, &opts.tx_or_sha)?;
        if opts.verify {
            let ledger = load_ledger(&opts.state_dir)?;
            if let Some(sum) = ledger.txs.get(&opts.tx_or_sha) {
                if sum.blob_sha256 != detail.blob_sha256 {
                    return Err(format!(
                        "[VESPER INTEGRITY ERROR] VTX ledger blob_sha256 mismatch for {}",
                        opts.tx_or_sha
                    ));
                }
            }
        }
        (Some(detail.tx_id), detail.blob_sha256)
    };

    let recalled = recall_unified_cas_blob(
        &opts.state_dir,
        &blob_sha,
        lines_range,
        opts.grep.as_deref(),
        opts.max_bytes,
        opts.verify,
    )?;
    let elapsed_ms = round3(t0.elapsed().as_secs_f64() * 1000.0);

    if opts.as_json {
        let content_str = String::from_utf8_lossy(&recalled.stdout_bytes).into_owned();
        let doc = json!({
            "ok": true,
            "schema_version": "1.0",
            "tx_id": tx_id_opt.unwrap_or_else(|| opts.tx_or_sha.clone()),
            "blob_sha256": blob_sha,
            "sha256_verified": recalled.sha256_verified,
            "mode": recalled.mode,
            "raw_bytes": recalled.raw_bytes,
            "raw_lines": recalled.raw_lines,
            "truncated": recalled.truncated,
            "elapsed_ms": elapsed_ms,
            "content": content_str,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        io::stdout()
            .write_all(&recalled.stdout_bytes)
            .map_err(|e| format!("stdout write: {e}"))?;
        let _ = io::stdout().flush();
    }
    Ok(0)
}

pub struct TxStatusOptions {
    pub state_dir: PathBuf,
    pub workspace_filter: Option<PathBuf>,
    pub limit: usize,
    pub as_json: bool,
}

pub fn execute_tx_status(opts: &TxStatusOptions) -> Result<i32, String> {
    ensure_no_symlink_components(&opts.state_dir).map_err(|e| e.to_string())?;
    let ledger = if opts.state_dir.exists() {
        load_ledger(&opts.state_dir)?
    } else {
        LedgerFile::default()
    };

    let ws_canon = opts
        .workspace_filter
        .as_ref()
        .map(|w| resolve_for_seatbelt(w).to_string_lossy().to_string());

    let mut matching: Vec<&LedgerTxSummary> = ledger
        .tx_order
        .iter()
        .rev()
        .filter_map(|id| ledger.txs.get(id))
        .filter(|t| {
            ws_canon
                .as_ref()
                .is_none_or(|wf| &t.workspace == wf)
        })
        .collect();

    let total_matching = matching.len();
    let mut valid_committed = 0usize;
    let mut committed_ro = 0usize;
    let mut invalidated_stale = 0usize;
    let mut undone = 0usize;
    let mut undone_partial = 0usize;
    let mut aborted_blast = 0usize;
    let mut denied_cap = 0usize;
    let mut total_undo_bytes = 0u64;

    for t in &matching {
        total_undo_bytes += t.retained_undo_bytes;
        match t.status.as_str() {
            "COMMITTED" => valid_committed += 1,
            "COMMITTED_READONLY" => committed_ro += 1,
            "INVALIDATED_STALE_LINEAGE" => invalidated_stale += 1,
            "UNDONE" => undone += 1,
            "UNDONE_PARTIAL_MVCC" => undone_partial += 1,
            "ABORTED_BLAST_RADIUS" => aborted_blast += 1,
            "DENIED_CAPABILITY" => denied_cap += 1,
            _ => {}
        }
    }

    if opts.limit > 0 && matching.len() > opts.limit {
        matching.truncate(opts.limit);
    }

    let cap_backend = active_vtx_cap_backend();
    let rows: Vec<Value> = matching
        .iter()
        .map(|t| {
            json!({
                "tx_id": t.tx_id,
                "tier": t.tier,
                "status": t.status,
                "cap_backend": t.cap_backend,
                "exit_code": t.exit_code,
                "gen": t.gen,
                "depends_on": t.depends_on,
                "delta": {
                    "created": t.created_count,
                    "modified": t.modified_count,
                    "deleted": t.deleted_count,
                    "formatted": format!("+{} ~{} -{}", t.created_count, t.modified_count, t.deleted_count),
                },
                "retained_undo_bytes": t.retained_undo_bytes,
                "blob_sha256": t.blob_sha256,
                "created_ms": t.created_ms,
            })
        })
        .collect();

    if opts.as_json {
        let doc = json!({
            "ok": true,
            "schema_version": "1.0",
            "cap_backend": cap_backend,
            "current_gen": ledger.current_gen,
            "total_transactions": total_matching,
            "total_retained_undo_bytes": total_undo_bytes,
            "lineage_health": {
                "healthy": invalidated_stale == 0 && undone_partial == 0,
                "committed": valid_committed,
                "committed_readonly": committed_ro,
                "undone": undone,
                "undone_partial_mvcc": undone_partial,
                "invalidated_stale_lineage": invalidated_stale,
                "aborted_blast_radius": aborted_blast,
                "denied_capability": denied_cap,
            },
            "transactions": rows,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "VesperOS VTX Status: gen={} total={} undo_retained={} B cap_backend={} stale_lineage={}",
            ledger.current_gen, total_matching, total_undo_bytes, cap_backend, invalidated_stale
        );
        for t in &matching {
            println!(
                "  {} [{}] tier={} delta=+{} ~{} -{} undo={}B cap={} exit={}",
                t.tx_id,
                t.status,
                t.tier,
                t.created_count,
                t.modified_count,
                t.deleted_count,
                t.retained_undo_bytes,
                t.cap_backend,
                t.exit_code
            );
        }
    }
    Ok(0)
}

#[allow(dead_code)]
fn _env_probe_unused() -> Option<String> {
    env::var("VESPER_STATE_DIR").ok()
}
