//! Pure-Rust 13 Write-Command POSIX Shim Topology Installer (`vesper shims` & `vesper activate --shims`).
//!
//! Generates loop-free POSIX `/bin/sh` wrappers for the 13 write commands:
//! `rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`.
//!
//! Each generated wrapper:
//! 1. Resolves the real underlying system binary by scanning `PATH` while stripping `<bin-dir>`
//!    (comparing both lexical `pwd` and physical `pwd -P` plus `$0` directory) so prepending
//!    `<bin-dir>` to `PATH` never causes self-recursion.
//! 2. Exports `VESPER_SHIM_WRAP=1`, `VESPER_SHIM_CMD`, `VESPER_DEFENSE_PIN_FILE`, and pinned
//!    `VESPER_PROTECTED_PATHS_FILE` / `VESPER_RULE_LEDGER_PATH` (respecting caller overrides when
//!    unhardened via `${VAR:-<pinned>}` and strictly enforcing the pinned path when hardened `0555`).
//! 3. `exec`s `"<vesper_bin>" exec -- "<real_cmd>" "$@"`.

use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::Subcommand;
use serde::Serialize;
use serde_json::{json, Value};
use vesper_core::fs_safe::{
    atomic_write_0600, ensure_no_symlink_components, ensure_secure_dir, read_bytes_nofollow,
};

use crate::defense_cmd::{
    build_and_write_defense_pin, clear_os_immutable_flag, BIN_DIR_PIN_FILENAME, STATE_PIN_FILENAME,
};

pub const SHIM_MARKER_PREFIX: &str = "# VesperOS-Managed-Shim:";
pub const SHIM_MARKER_HEADER: &str = "# VesperOS-Managed-Shim: v3";
pub const PROFILE_MARKER_START: &str = "# >>> vesper-activate v1 >>>";
pub const PROFILE_MARKER_END: &str = "# <<< vesper-activate v1 <<<";

pub const RECOMMENDED_WRITE_COMMANDS: [&str; 13] = [
    "rm", "mv", "cp", "dd", "truncate", "sed", "tee", "ln", "install", "rsync", "patch", "tar",
    "unzip",
];

pub const MINIMAL_WRITE_COMMANDS: [&str; 4] = ["rm", "mv", "cp", "dd"];

static SHIM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Subcommand)]
pub enum ShimsSubcommands {
    /// Install the 13 POSIX write-command shims and record cryptographic `defense_pin.json`
    Install {
        /// Target shim directory (defaults to `<state_dir>/shims`)
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Protected paths policy manifest (`protected_paths.json`)
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Shim command preset (`recommended`, `minimal`, or `full`)
        #[arg(long, default_value = "recommended")]
        preset: String,
        /// Optional `rule_ledger.json` path pinned into shims and `defense_pin.json`
        #[arg(long)]
        rule_ledger: Option<PathBuf>,
        /// Explicit `vesper` binary path recorded in shim wrappers
        #[arg(long)]
        bin_path: Option<PathBuf>,
        /// Explicit defense pin file path override
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Target home directory override
        #[arg(long)]
        home: Option<PathBuf>,
        /// Skip mutating `~/.bashrc` / `~/.zshrc` (default safe behavior unless `--update-profile`)
        #[arg(long)]
        no_profile: bool,
        /// Explicitly write idempotent `PATH` marker block into user shell profile
        #[arg(long)]
        update_profile: bool,
        /// Overwrite existing non-VesperOS files in `--bin-dir`
        #[arg(long)]
        force: bool,
        /// Preview shim generation without writing to disk
        #[arg(long)]
        dry_run: bool,
    },
    /// Inspect installed VesperOS shims and defense pin state
    Status {
        /// Target shim directory (defaults to `<state_dir>/shims` or pinned `bin_dir`)
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Optional defense pin file path override
        #[arg(long)]
        pin_file: Option<PathBuf>,
    },
    /// Cleanly remove VesperOS-managed shims and profile marker block without touching user tools
    Uninstall {
        /// Target shim directory (defaults to `<state_dir>/shims` or pinned `bin_dir`)
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Optional defense pin file path override
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Target home directory override
        #[arg(long)]
        home: Option<PathBuf>,
        /// Preview shim removal without modifying disk
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct ShimInstallReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub action: &'static str,
    pub dry_run: bool,
    pub preset: String,
    pub bin_dir: String,
    pub vesper_bin: String,
    pub policy_path: Option<String>,
    pub rule_ledger_path: Option<String>,
    pub pin_file: String,
    pub mirror_pin_files: Vec<String>,
    pub commands: Vec<String>,
    pub installed_count: usize,
    pub updated_profiles: Vec<String>,
    pub export_path_hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShimStatusReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub bin_dir: String,
    pub pin_file: Option<String>,
    pub installed_shims: Vec<String>,
    pub installed_count: usize,
    pub path_active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShimUninstallReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub action: &'static str,
    pub dry_run: bool,
    pub bin_dir: String,
    pub removed_shims: Vec<String>,
    pub removed_pin_files: Vec<String>,
    pub updated_profiles: Vec<String>,
}

pub fn resolve_preset_commands(preset_raw: &str) -> Result<(String, Vec<String>), String> {
    let key = preset_raw.trim().to_ascii_lowercase();
    match key.as_str() {
        "recommended" | "writes" => Ok((
            "recommended".to_string(),
            RECOMMENDED_WRITE_COMMANDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )),
        "minimal" => Ok((
            "minimal".to_string(),
            MINIMAL_WRITE_COMMANDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )),
        "full" => Ok((
            "full".to_string(),
            RECOMMENDED_WRITE_COMMANDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )),
        other => Err(format!(
            "Invalid --preset '{other}': expected 'recommended', 'minimal', or 'full'."
        )),
    }
}

fn sh_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

fn normalize_abs_path(raw: &Path) -> PathBuf {
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(raw)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn validate_single_line_path(path: &Path, label: &str) -> Result<PathBuf, String> {
    let s = path.to_string_lossy();
    if s.trim().is_empty() || s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(format!(
            "{label} must be a non-empty single-line path without control characters."
        ));
    }
    Ok(normalize_abs_path(path))
}

fn validate_json_object_file(path: &Path, label: &str) -> Result<PathBuf, String> {
    let norm = validate_single_line_path(path, label)?;
    ensure_no_symlink_components(&norm)
        .map_err(|e| format!("Refusing symlinked {label} '{}': {e}", norm.display()))?;
    let meta = fs::symlink_metadata(&norm)
        .map_err(|e| format!("Unable to open {label} '{}': {e}", norm.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{label} '{}' must be an existing regular non-symlink file.",
            norm.display()
        ));
    }
    let bytes = read_bytes_nofollow(&norm)
        .map_err(|e| format!("Failed to read {label} '{}': {e}", norm.display()))?;
    let parsed: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{label} '{}' contains invalid JSON: {e}", norm.display()))?;
    if !parsed.is_object() {
        return Err(format!(
            "{label} '{}' root must be a JSON object.",
            norm.display()
        ));
    }
    Ok(norm)
}

pub fn is_vesper_managed_shim(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Ok(bytes) = read_bytes_nofollow(path) else {
        return false;
    };
    let head_len = bytes.len().min(512);
    let head = String::from_utf8_lossy(&bytes[..head_len]);
    head.contains(SHIM_MARKER_PREFIX)
}

fn atomic_write_0755(dest: &Path, content: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or_else(|| format!("Invalid shim destination '{}'", dest.display()))?;
    ensure_secure_dir(parent)
        .map_err(|e| format!("Refusing unsafe shim dir '{}': {e}", parent.display()))?;
    if let Ok(m) = fs::symlink_metadata(dest) {
        if m.file_type().is_symlink() {
            return Err(format!(
                "Refusing to overwrite symlink shim destination '{}'",
                dest.display()
            ));
        }
    }
    let seq = SHIM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = dest.file_name().and_then(|s| s.to_str()).unwrap_or("shim");
    let tmp_path = parent.join(format!(".{fname}.vesper_shim.{}.{seq}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&tmp_path)
        .map_err(|e| format!("Failed creating temporary shim '{}': {e}", tmp_path.display()))?;
    if let Err(err) = (|| -> std::io::Result<()> {
        f.write_all(content)?;
        f.sync_all()?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing shim '{}': {err}", dest.display()));
    }
    Ok(())
}

pub fn render_posix_shim_script(
    cmd_name: &str,
    vesper_bin: &Path,
    bin_dir: &Path,
    bin_dir_real: &Path,
    pin_file: &Path,
    policy_path: Option<&Path>,
    rule_ledger_path: Option<&Path>,
) -> String {
    let q_vesper = sh_single_quote(&vesper_bin.to_string_lossy());
    let q_cmd = sh_single_quote(cmd_name);
    let q_shim_dir = sh_single_quote(&bin_dir.to_string_lossy());
    let q_shim_real = sh_single_quote(&bin_dir_real.to_string_lossy());
    let q_pin = sh_single_quote(&pin_file.to_string_lossy());

    let mut lines = vec![
        "#!/bin/sh".to_string(),
        SHIM_MARKER_HEADER.to_string(),
        format!("# Command: {cmd_name}"),
        "set -eu".to_string(),
        String::new(),
        format!("VESPER_BIN={q_vesper}"),
        format!("VESPER_CMD={q_cmd}"),
        format!("SHIM_DIR={q_shim_dir}"),
        format!("SHIM_DIR_REAL={q_shim_real}"),
        format!("VESPER_PIN_FILE={q_pin}"),
        "case \"$0\" in".to_string(),
        "  */*) SELF_RAW=\"${0%/*}\"; [ -n \"$SELF_RAW\" ] || SELF_RAW=\"/\" ;;".to_string(),
        "  *) SELF_RAW=\".\" ;;".to_string(),
        "esac".to_string(),
        "SELF_DIR=$(CDPATH= cd -- \"$SELF_RAW\" 2>/dev/null && pwd -P) || SELF_DIR=\"$SHIM_DIR_REAL\"".to_string(),
        String::new(),
        "# Resolve real underlying system binary while stripping this shim directory from PATH scan.".to_string(),
        "REAL_BIN=\"\"".to_string(),
        "SCAN_PATH=\"${PATH:-}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin\"".to_string(),
        "OLD_IFS=$IFS".to_string(),
        "set -f".to_string(),
        "IFS=:".to_string(),
        "for DIR in $SCAN_PATH; do".to_string(),
        "  [ -n \"$DIR\" ] || continue".to_string(),
        "  DIR_NORM=$(CDPATH= cd -- \"$DIR\" 2>/dev/null && pwd) || DIR_NORM=\"$DIR\"".to_string(),
        "  DIR_REAL=$(CDPATH= cd -- \"$DIR\" 2>/dev/null && pwd -P) || DIR_REAL=\"$DIR_NORM\"".to_string(),
        "  if [ \"$DIR_NORM\" = \"$SHIM_DIR\" ] || [ \"$DIR_REAL\" = \"$SHIM_DIR_REAL\" ] || [ \"$DIR_NORM\" = \"$SHIM_DIR_REAL\" ] || [ \"$DIR_REAL\" = \"$SHIM_DIR\" ] || [ \"$DIR_REAL\" = \"$SELF_DIR\" ]; then".to_string(),
        "    continue".to_string(),
        "  fi".to_string(),
        "  CAND=\"$DIR/$VESPER_CMD\"".to_string(),
        "  if [ -f \"$CAND\" ] && [ -x \"$CAND\" ]; then".to_string(),
        "    REAL_BIN=\"$CAND\"".to_string(),
        "    break".to_string(),
        "  fi".to_string(),
        "done".to_string(),
        "IFS=$OLD_IFS".to_string(),
        "set +f".to_string(),
        String::new(),
        "if [ -z \"$REAL_BIN\" ]; then".to_string(),
        "  printf 'vesper-shim: real binary for %s not found in PATH\\n' \"$VESPER_CMD\" >&2".to_string(),
        "  exit 127".to_string(),
        "fi".to_string(),
        String::new(),
        "# Detect read-only hardened mode (0555 -> '-r-x...') independent of root/non-root euid or wiped PATH.".to_string(),
        "HARDENED=0".to_string(),
        "LS_BIN=\"/bin/ls\"".to_string(),
        "[ -x \"$LS_BIN\" ] || LS_BIN=\"/usr/bin/ls\"".to_string(),
        "case \"$(\"$LS_BIN\" -ld \"$0\" 2>/dev/null || true)\" in".to_string(),
        "  -r-x*|-r--*) HARDENED=1 ;;".to_string(),
        "esac".to_string(),
        String::new(),
        "VESPER_SHIM_WRAP=1".to_string(),
        "VESPER_SHIM_CMD=\"$VESPER_CMD\"".to_string(),
        "VESPER_DEFENSE_PIN_FILE=\"${VESPER_DEFENSE_PIN_FILE:-$VESPER_PIN_FILE}\"".to_string(),
        "if [ \"$HARDENED\" -eq 1 ]; then".to_string(),
        "  VESPER_DEFENSE_PIN_FILE=\"$VESPER_PIN_FILE\"".to_string(),
        "fi".to_string(),
        "export VESPER_SHIM_WRAP VESPER_SHIM_CMD VESPER_DEFENSE_PIN_FILE".to_string(),
    ];

    if let Some(pol) = policy_path {
        let q_pol = sh_single_quote(&pol.to_string_lossy());
        lines.push(format!("PINNED_POLICY={q_pol}"));
        lines.push("if [ \"$HARDENED\" -eq 1 ]; then".to_string());
        lines.push("  VESPER_PROTECTED_PATHS_FILE=\"$PINNED_POLICY\"".to_string());
        lines.push("else".to_string());
        lines.push(
            "  VESPER_PROTECTED_PATHS_FILE=\"${VESPER_PROTECTED_PATHS_FILE:-$PINNED_POLICY}\""
                .to_string(),
        );
        lines.push("fi".to_string());
        lines.push("export VESPER_PROTECTED_PATHS_FILE".to_string());
    }

    if let Some(led) = rule_ledger_path {
        let q_led = sh_single_quote(&led.to_string_lossy());
        lines.push(format!("PINNED_LEDGER={q_led}"));
        lines.push("if [ \"$HARDENED\" -eq 1 ]; then".to_string());
        lines.push("  VESPER_RULE_LEDGER_PATH=\"$PINNED_LEDGER\"".to_string());
        lines.push("else".to_string());
        lines.push(
            "  VESPER_RULE_LEDGER_PATH=\"${VESPER_RULE_LEDGER_PATH:-$PINNED_LEDGER}\"".to_string(),
        );
        lines.push("fi".to_string());
        lines.push("export VESPER_RULE_LEDGER_PATH".to_string());
    }

    lines.push(String::new());
    lines.push("exec \"$VESPER_BIN\" exec -- \"$REAL_BIN\" ${1+\"$@\"}".to_string());
    lines.push(String::new());
    lines.join("\n")
}

fn upsert_profile_marker_block(home: &Path, bin_dir: &Path) -> Result<Vec<String>, String> {
    let mut updated = Vec::new();
    let block = format!(
        "{PROFILE_MARKER_START}\nexport PATH=\"{}:$PATH\"\n{PROFILE_MARKER_END}\n",
        bin_dir.display()
    );
    let mut targets = Vec::new();
    for rc in [".bashrc", ".zshrc"] {
        let p = home.join(rc);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            targets.push(p);
        }
    }
    if targets.is_empty() {
        targets.push(home.join(".bashrc"));
    }

    for rc_path in targets {
        ensure_no_symlink_components(&rc_path)
            .map_err(|e| format!("Refusing symlinked profile '{}': {e}", rc_path.display()))?;
        let existing = if rc_path.exists() {
            String::from_utf8(
                read_bytes_nofollow(&rc_path)
                    .map_err(|e| format!("Failed reading '{}': {e}", rc_path.display()))?,
            )
            .map_err(|_| format!("Profile '{}' is not UTF-8", rc_path.display()))?
        } else {
            String::new()
        };

        let next = if let (Some(s_idx), Some(e_rel)) = (
            existing.find(PROFILE_MARKER_START),
            existing.find(PROFILE_MARKER_END),
        ) {
            if e_rel >= s_idx {
                let mut end_idx = e_rel + PROFILE_MARKER_END.len();
                if existing[end_idx..].starts_with('\n') {
                    end_idx += 1;
                }
                let mut out = String::with_capacity(existing.len() + block.len());
                out.push_str(&existing[..s_idx]);
                out.push_str(&block);
                out.push_str(&existing[end_idx..]);
                out
            } else {
                format!("{existing}\n{block}")
            }
        } else if existing.is_empty() || existing.ends_with('\n') {
            format!("{existing}{block}")
        } else {
            format!("{existing}\n{block}")
        };

        if next != existing {
            atomic_write_0600(&rc_path, next.as_bytes())
                .map_err(|e| format!("Failed updating profile '{}': {e}", rc_path.display()))?;
            updated.push(rc_path.display().to_string());
        }
    }
    Ok(updated)
}

pub fn remove_profile_marker_blocks(home: &Path, dry_run: bool) -> Result<Vec<String>, String> {
    let mut updated = Vec::new();
    for rc in [".bashrc", ".zshrc", ".profile"] {
        let rc_path = home.join(rc);
        let Ok(meta) = fs::symlink_metadata(&rc_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(bytes) = read_bytes_nofollow(&rc_path) else {
            continue;
        };
        let Ok(existing) = String::from_utf8(bytes) else {
            continue;
        };
        let (Some(s_idx), Some(e_rel)) = (
            existing.find(PROFILE_MARKER_START),
            existing.find(PROFILE_MARKER_END),
        ) else {
            continue;
        };
        if e_rel < s_idx {
            continue;
        }
        let mut end_idx = e_rel + PROFILE_MARKER_END.len();
        if existing[end_idx..].starts_with("\r\n") {
            end_idx += 2;
        } else if existing[end_idx..].starts_with('\n') {
            end_idx += 1;
        }
        let mut cleaned = String::with_capacity(existing.len());
        cleaned.push_str(&existing[..s_idx]);
        cleaned.push_str(&existing[end_idx..]);
        if !dry_run {
            atomic_write_0600(&rc_path, cleaned.as_bytes())
                .map_err(|e| format!("Failed cleaning profile '{}': {e}", rc_path.display()))?;
        }
        updated.push(rc_path.display().to_string());
    }
    Ok(updated)
}

pub struct ShimInstallOptions<'a> {
    pub version: &'a str,
    pub state_dir: &'a Path,
    pub home: &'a Path,
    pub vesper_bin: &'a Path,
    pub explicit_bin_dir: Option<&'a Path>,
    pub policy_path: Option<&'a Path>,
    pub rule_ledger_path: Option<&'a Path>,
    pub explicit_pin_file: Option<&'a Path>,
    pub preset: &'a str,
    pub no_profile: bool,
    pub update_profile: bool,
    pub force: bool,
    pub dry_run: bool,
    pub host_hook_paths: &'a [PathBuf],
}

pub fn execute_shims_install(opts: &ShimInstallOptions<'_>) -> Result<ShimInstallReport, String> {
    let (preset_norm, commands) = resolve_preset_commands(opts.preset)?;

    let raw_bin_dir = match opts.explicit_bin_dir {
        Some(bd) => bd.to_path_buf(),
        None => opts.state_dir.join("shims"),
    };
    let bin_dir = validate_single_line_path(&raw_bin_dir, "--bin-dir")?;
    if bin_dir == Path::new("/") || bin_dir == opts.home {
        return Err(format!(
            "Refusing unsafe --bin-dir target: {}",
            bin_dir.display()
        ));
    }
    ensure_no_symlink_components(&bin_dir)
        .map_err(|e| format!("Refusing symlinked --bin-dir '{}': {e}", bin_dir.display()))?;

    let vesper_bin = validate_single_line_path(opts.vesper_bin, "--bin-path")?;
    let policy_norm = opts
        .policy_path
        .map(|p| validate_json_object_file(p, "--policy"))
        .transpose()?;
    let ledger_norm = opts
        .rule_ledger_path
        .map(|p| validate_json_object_file(p, "--rule-ledger"))
        .transpose()?;
    let pin_override = opts
        .explicit_pin_file
        .map(|p| validate_single_line_path(p, "--pin-file"))
        .transpose()?;

    // Pre-flight check all target shim destinations so we never partially overwrite non-Vesper binaries
    for cmd in &commands {
        let dest = bin_dir.join(cmd);
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to overwrite symlink in --bin-dir: '{}'",
                    dest.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "Refusing to overwrite directory in --bin-dir: '{}'",
                    dest.display()
                ));
            }
            if (meta.permissions().mode() & 0o200) == 0 {
                return Err(format!(
                    "Existing shim '{}' is read-only/hardened; run 'vesper harden --unlock' before updating.",
                    dest.display()
                ));
            }
            if !opts.force && !is_vesper_managed_shim(&dest) {
                return Err(format!(
                    "Refusing to overwrite existing non-VesperOS binary '{}'; pass --force or use a dedicated --bin-dir.",
                    dest.display()
                ));
            }
        }
    }

    if !opts.dry_run {
        ensure_secure_dir(&bin_dir)
            .map_err(|e| format!("Failed creating --bin-dir '{}': {e}", bin_dir.display()))?;
    }
    let bin_dir_real = fs::canonicalize(&bin_dir).unwrap_or_else(|_| bin_dir.clone());
    let shim_pin_ref = pin_override
        .clone()
        .unwrap_or_else(|| bin_dir.join(BIN_DIR_PIN_FILENAME));

    if !opts.dry_run {
        for cmd in &commands {
            let script = render_posix_shim_script(
                cmd,
                &vesper_bin,
                &bin_dir,
                &bin_dir_real,
                &shim_pin_ref,
                policy_norm.as_deref(),
                ledger_norm.as_deref(),
            );
            atomic_write_0755(&bin_dir.join(cmd), script.as_bytes())?;
        }
    }

    let manifest = build_and_write_defense_pin(
        opts.version,
        opts.state_dir,
        &bin_dir,
        pin_override.as_deref(),
        &vesper_bin,
        policy_norm.as_deref(),
        ledger_norm.as_deref(),
        &preset_norm,
        &commands,
        opts.host_hook_paths,
        opts.dry_run,
    )?;

    let updated_profiles = if opts.update_profile && !opts.no_profile && !opts.dry_run {
        upsert_profile_marker_block(opts.home, &bin_dir)?
    } else {
        Vec::new()
    };

    let export_hint = format!("export PATH=\"{}:$PATH\"", bin_dir.display());
    Ok(ShimInstallReport {
        ok: true,
        schema_version: "1.0",
        version: opts.version.to_string(),
        action: "shims_install",
        dry_run: opts.dry_run,
        preset: preset_norm,
        bin_dir: bin_dir.display().to_string(),
        vesper_bin: vesper_bin.display().to_string(),
        policy_path: policy_norm.map(|p| p.display().to_string()),
        rule_ledger_path: ledger_norm.map(|p| p.display().to_string()),
        pin_file: manifest.primary_pin_path,
        mirror_pin_files: manifest.mirror_pin_paths,
        installed_count: commands.len(),
        commands,
        updated_profiles,
        export_path_hint: export_hint,
    })
}

pub fn remove_vesper_shims_in_dir(
    bin_dir: &Path,
    state_dir: Option<&Path>,
    explicit_pin_file: Option<&Path>,
    home: Option<&Path>,
    dry_run: bool,
) -> Result<ShimUninstallReport, String> {
    let norm_bin = validate_single_line_path(bin_dir, "--bin-dir")?;
    ensure_no_symlink_components(&norm_bin)
        .map_err(|e| format!("Refusing symlinked --bin-dir '{}': {e}", norm_bin.display()))?;

    let mut removed_shims = Vec::new();
    if norm_bin.is_dir() {
        let entries = fs::read_dir(&norm_bin)
            .map_err(|e| format!("Failed reading '{}': {e}", norm_bin.display()))?;
        for entry in entries.flatten() {
            let p = entry.path();
            if is_vesper_managed_shim(&p) {
                if !dry_run {
                    let _ = clear_os_immutable_flag(&p);
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
                    fs::remove_file(&p)
                        .map_err(|e| format!("Failed removing shim '{}': {e}", p.display()))?;
                }
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    removed_shims.push(name.to_string());
                }
            }
        }
    }
    removed_shims.sort();

    let mut pin_candidates = vec![norm_bin.join(BIN_DIR_PIN_FILENAME)];
    if let Some(pf) = explicit_pin_file {
        pin_candidates.push(pf.to_path_buf());
    }
    if let Some(sd) = state_dir {
        pin_candidates.push(sd.join(STATE_PIN_FILENAME));
    }

    let mut removed_pins = Vec::new();
    for pf in pin_candidates {
        if fs::symlink_metadata(&pf).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            // Only remove state_dir/defense_pin.json if its bin_dir matches norm_bin (or if it is norm_bin/.vesper-defense-pin.json)
            let should_remove = if pf.file_name().and_then(|s| s.to_str())
                == Some(BIN_DIR_PIN_FILENAME)
                || explicit_pin_file.is_some_and(|ep| ep == pf)
            {
                true
            } else if let Ok(raw) = read_bytes_nofollow(&pf) {
                serde_json::from_slice::<Value>(&raw)
                    .ok()
                    .and_then(|v| {
                        v.get("bin_dir")
                            .and_then(Value::as_str)
                            .map(|s| Path::new(s) == norm_bin)
                    })
                    .unwrap_or(true)
            } else {
                false
            };

            if should_remove {
                let s = pf.display().to_string();
                if !removed_pins.contains(&s) {
                    if !dry_run {
                        let _ = clear_os_immutable_flag(&pf);
                        let _ = fs::set_permissions(&pf, fs::Permissions::from_mode(0o600));
                        let _ = fs::remove_file(&pf);
                    }
                    removed_pins.push(s);
                }
            }
        }
    }

    let updated_profiles = if let Some(h) = home {
        remove_profile_marker_blocks(h, dry_run)?
    } else {
        Vec::new()
    };

    Ok(ShimUninstallReport {
        ok: true,
        schema_version: "1.0",
        version: env!("CARGO_PKG_VERSION").to_string(),
        action: "shims_uninstall",
        dry_run,
        bin_dir: norm_bin.display().to_string(),
        removed_shims,
        removed_pin_files: removed_pins,
        updated_profiles,
    })
}

fn resolve_default_home() -> Result<PathBuf, String> {
    if let Some(ov) = env::var_os("VESPER_HOME_OVERRIDE").filter(|v| !v.is_empty()) {
        Ok(normalize_abs_path(Path::new(&ov)))
    } else if let Some(hm) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        Ok(normalize_abs_path(Path::new(&hm)))
    } else {
        Err("Unable to resolve target home directory (pass --home or set HOME).".to_string())
    }
}

pub fn run_shims_command(
    version: &str,
    action: ShimsSubcommands,
    state_dir: &Path,
    default_vesper_bin: Option<&Path>,
    as_json: bool,
) -> ExitCode {
    match action {
        ShimsSubcommands::Install {
            bin_dir,
            policy,
            preset,
            rule_ledger,
            bin_path,
            pin_file,
            home,
            no_profile,
            update_profile,
            force,
            dry_run,
        } => {
            let resolved_home = match home
                .as_deref()
                .map(|h| validate_single_line_path(h, "--home"))
                .unwrap_or_else(resolve_default_home)
            {
                Ok(h) => h,
                Err(err) => return emit_shim_err(&err, as_json),
            };
            let exe_buf;
            let eff_bin = if let Some(bp) = bin_path.as_deref() {
                bp
            } else if let Some(dbp) = default_vesper_bin {
                dbp
            } else {
                match env::current_exe() {
                    Ok(p) => {
                        exe_buf = p;
                        exe_buf.as_path()
                    }
                    Err(e) => {
                        return emit_shim_err(
                            &format!("Unable to resolve active vesper binary: {e}"),
                            as_json,
                        )
                    }
                }
            };
            let hook_paths = [
                resolved_home.join(".claude").join("settings.json"),
                resolved_home.join(".cursor").join("hooks.json"),
            ];
            let opts = ShimInstallOptions {
                version,
                state_dir,
                home: &resolved_home,
                vesper_bin: eff_bin,
                explicit_bin_dir: bin_dir.as_deref(),
                policy_path: policy.as_deref(),
                rule_ledger_path: rule_ledger.as_deref(),
                explicit_pin_file: pin_file.as_deref(),
                preset: &preset,
                no_profile,
                update_profile,
                force,
                dry_run,
                host_hook_paths: &hook_paths,
            };
            match execute_shims_install(&opts) {
                Ok(rep) => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rep)
                                .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!(
                            "VesperOS Shims ({}): {} command(s) in {}",
                            if rep.dry_run { "DRY-RUN" } else { "INSTALLED" },
                            rep.installed_count,
                            rep.bin_dir
                        );
                        println!("  pin_file : {}", rep.pin_file);
                        println!("  activate : {}", rep.export_path_hint);
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => emit_shim_err(&err, as_json),
            }
        }
        ShimsSubcommands::Status {
            bin_dir,
            pin_file,
        } => {
            let eff_pin = pin_file
                .or_else(|| {
                    env::var_os("VESPER_DEFENSE_PIN_FILE")
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                })
                .or_else(|| {
                    let p = state_dir.join(STATE_PIN_FILENAME);
                    p.is_file().then_some(p)
                });

            let target_bin_dir = if let Some(bd) = bin_dir {
                normalize_abs_path(&bd)
            } else if let Some(ref pf) = eff_pin {
                read_bytes_nofollow(pf)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| v.get("bin_dir").and_then(Value::as_str).map(PathBuf::from))
                    .unwrap_or_else(|| state_dir.join("shims"))
            } else {
                state_dir.join("shims")
            };

            let mut installed = Vec::new();
            if target_bin_dir.is_dir() {
                if let Ok(entries) = fs::read_dir(&target_bin_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if is_vesper_managed_shim(&p) {
                            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                                installed.push(name.to_string());
                            }
                        }
                    }
                }
            }
            installed.sort();

            let bin_pin = target_bin_dir.join(BIN_DIR_PIN_FILENAME);
            let final_pin = eff_pin.or_else(|| bin_pin.is_file().then_some(bin_pin));
            let path_active = env::var_os("PATH").is_some_and(|pv| {
                env::split_paths(&pv).any(|d| normalize_abs_path(&d) == target_bin_dir)
            });

            let rep = ShimStatusReport {
                ok: true,
                schema_version: "1.0",
                version: version.to_string(),
                bin_dir: target_bin_dir.display().to_string(),
                pin_file: final_pin.map(|p| p.display().to_string()),
                installed_count: installed.len(),
                installed_shims: installed,
                path_active,
            };
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "VesperOS Shims Status: {} installed in {} (path_active={})",
                    rep.installed_count, rep.bin_dir, rep.path_active
                );
            }
            ExitCode::SUCCESS
        }
        ShimsSubcommands::Uninstall {
            bin_dir,
            pin_file,
            home,
            dry_run,
        } => {
            let resolved_home = home
                .as_deref()
                .map(normalize_abs_path)
                .or_else(|| resolve_default_home().ok());
            let target_bin = if let Some(bd) = bin_dir {
                bd
            } else {
                let state_pin = state_dir.join(STATE_PIN_FILENAME);
                read_bytes_nofollow(&state_pin)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| v.get("bin_dir").and_then(Value::as_str).map(PathBuf::from))
                    .unwrap_or_else(|| state_dir.join("shims"))
            };
            match remove_vesper_shims_in_dir(
                &target_bin,
                Some(state_dir),
                pin_file.as_deref(),
                resolved_home.as_deref(),
                dry_run,
            ) {
                Ok(rep) => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rep)
                                .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!(
                            "VesperOS Shims Uninstall ({}): removed {} shim(s) from {}",
                            if rep.dry_run { "DRY-RUN" } else { "CLEAN" },
                            rep.removed_shims.len(),
                            rep.bin_dir
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => emit_shim_err(&err, as_json),
            }
        }
    }
}

fn emit_shim_err(msg: &str, as_json: bool) -> ExitCode {
    if as_json {
        println!(
            "{}",
            json!({
                "ok": false,
                "error": msg,
                "error_type": "ShimConfigError",
            })
        );
    } else {
        eprintln!("error: {msg}");
    }
    ExitCode::from(2)
}
