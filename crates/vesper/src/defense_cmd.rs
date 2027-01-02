//! Pure-Rust Defense Integrity Pinning, `vesper audit`, `vesper harden`, and `vesper doctor`
//! Defense Drift Verifier.
//!
//! Provides:
//! - Cryptographic SHA-256 + octal file mode pinning (`defense_pin.json` & `.vesper-defense-pin.json`)
//!   covering the `vesper` binary, `protected_paths` policy manifest, `rule_ledger.json`,
//!   all generated POSIX shim scripts, and active host hook config files.
//! - `vesper audit`: one-shot SHA-256, existence, symlink-refusal, and permission drift verifier
//!   exiting `0` when `HEALTHY` and `1` when `DRIFTED` / `UNPINNED` / missing / tampered.
//! - `vesper harden`: L1 read-only (`0o555` shims, `0o444` policy/ledger/pin) and L2 OS-immutable
//!   (`chflags uchg` syscall on macOS / `FS_IOC_SETFLAGS` ioctl + `chattr +i` on Linux) with
//!   honest cloud-container / non-root `EPERM` fallback (`effective_level = "L1_READONLY"`,
//!   `degraded = true`, `exit 0`), plus `--unlock` round-trip restoration.
//! - Read-only `probe_doctor_defense_integrity` folded directly into `vesper doctor`.

use std::collections::HashSet;
use std::env;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vesper_core::cas::sha256_hex;
use vesper_core::fs_safe::{
    atomic_write_0600, ensure_no_symlink_components, ensure_secure_dir, read_bytes_nofollow,
};

pub const STATE_PIN_FILENAME: &str = "defense_pin.json";
pub const BIN_DIR_PIN_FILENAME: &str = ".vesper-defense-pin.json";

pub const LEVEL_L0_STANDARD: &str = "L0_STANDARD";
pub const LEVEL_L1_READONLY: &str = "L1_READONLY";
pub const LEVEL_L2_IMMUTABLE: &str = "L2_IMMUTABLE";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedArtifact {
    pub kind: String,
    pub name: String,
    pub path: String,
    pub sha256: String,
    pub expected_mode: String,
    pub unlocked_mode: String,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefensePinManifest {
    pub schema_version: String,
    pub version: String,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub hardening_level: String,
    pub bin_dir: String,
    pub vesper_bin: String,
    pub policy_path: Option<String>,
    pub rule_ledger_path: Option<String>,
    pub primary_pin_path: String,
    pub mirror_pin_paths: Vec<String>,
    pub preset: String,
    pub commands: Vec<String>,
    pub artifacts: Vec<PinnedArtifact>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriftedArtifact {
    pub kind: String,
    pub name: String,
    pub path: String,
    pub reason: String,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub expected_mode: Option<String>,
    pub actual_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub status: &'static str,
    pub pin_file: Option<String>,
    pub hardening_level: String,
    pub checked_files: usize,
    pub drifted_files: Vec<DriftedArtifact>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardenReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub action: &'static str,
    pub pin_file: String,
    pub requested_level: String,
    pub effective_level: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub hardened_files: Vec<String>,
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn format_mode_octal(mode: u32) -> String {
    format!("{:04o}", mode & 0o777)
}

pub fn parse_mode_octal(raw: &str) -> Option<u32> {
    u32::from_str_radix(raw.trim(), 8).ok().map(|m| m & 0o777)
}

pub fn snapshot_artifact(
    kind: &str,
    name: &str,
    path: &Path,
    executable: bool,
) -> Result<PinnedArtifact, String> {
    ensure_no_symlink_components(path)
        .map_err(|e| format!("Refusing symlinked {kind} '{}': {e}", path.display()))?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Unable to stat {kind} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Pinned {kind} '{}' must be a regular non-symlink file.",
            path.display()
        ));
    }
    let bytes = read_bytes_nofollow(path)
        .map_err(|e| format!("Failed to read {kind} '{}': {e}", path.display()))?;
    let digest = sha256_hex(&bytes);
    let mode_num = meta.permissions().mode() & 0o777;
    let mode_str = format_mode_octal(mode_num);
    let unlocked_num = if executable {
        0o755
    } else if (mode_num & 0o200) != 0 {
        mode_num
    } else if mode_num == 0o400 {
        0o600
    } else {
        0o644
    };
    Ok(PinnedArtifact {
        kind: kind.to_string(),
        name: name.to_string(),
        path: path.display().to_string(),
        sha256: digest,
        expected_mode: mode_str,
        unlocked_mode: format_mode_octal(unlocked_num),
        executable,
    })
}

pub fn write_pin_manifest_files(manifest: &DefensePinManifest) -> Result<(), String> {
    let mut rendered =
        serde_json::to_string_pretty(manifest).map_err(|e| format!("JSON serialize error: {e}"))?;
    rendered.push('\n');

    let mut targets = vec![PathBuf::from(&manifest.primary_pin_path)];
    for mp in &manifest.mirror_pin_paths {
        let p = PathBuf::from(mp);
        if !targets.contains(&p) {
            targets.push(p);
        }
    }

    for target in &targets {
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_secure_dir(parent).map_err(|e| {
                    format!(
                        "Refusing unsafe defense pin directory '{}': {e}",
                        parent.display()
                    )
                })?;
            }
        }
        // Best-effort clear immutable/readonly lock on existing pin file before authorized update
        if fs::symlink_metadata(target).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            let _ = clear_os_immutable_flag(target);
            let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
        }
        atomic_write_0600(target, rendered.as_bytes()).map_err(|e| {
            format!(
                "Failed to write defense pin file '{}': {e}",
                target.display()
            )
        })?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn build_and_write_defense_pin(
    version: &str,
    state_dir: &Path,
    bin_dir: &Path,
    explicit_pin_file: Option<&Path>,
    vesper_bin: &Path,
    policy_path: Option<&Path>,
    rule_ledger_path: Option<&Path>,
    preset: &str,
    commands: &[String],
    host_hook_paths: &[PathBuf],
    dry_run: bool,
) -> Result<DefensePinManifest, String> {
    let primary_pin = if let Some(pf) = explicit_pin_file {
        pf.to_path_buf()
    } else if let Some(env_pf) = env::var_os("VESPER_DEFENSE_PIN_FILE").filter(|v| !v.is_empty()) {
        PathBuf::from(env_pf)
    } else {
        state_dir.join(STATE_PIN_FILENAME)
    };
    let bin_pin = bin_dir.join(BIN_DIR_PIN_FILENAME);
    let mut mirrors = Vec::new();
    if bin_pin != primary_pin {
        mirrors.push(bin_pin.display().to_string());
    }
    let state_default_pin = state_dir.join(STATE_PIN_FILENAME);
    if state_default_pin != primary_pin && state_default_pin != bin_pin {
        mirrors.push(state_default_pin.display().to_string());
    }

    let mut artifacts = Vec::new();
    if vesper_bin.is_file() {
        artifacts.push(snapshot_artifact(
            "vesper_binary",
            "vesper",
            vesper_bin,
            true,
        )?);
    }
    if let Some(pol) = policy_path {
        artifacts.push(snapshot_artifact("policy", "protected_paths", pol, false)?);
    }
    if let Some(led) = rule_ledger_path {
        artifacts.push(snapshot_artifact("rule_ledger", "rule_ledger", led, false)?);
    }
    if !dry_run {
        for cmd in commands {
            let shim_p = bin_dir.join(cmd);
            artifacts.push(snapshot_artifact("shim", cmd, &shim_p, true)?);
        }
    }
    for hook_p in host_hook_paths {
        if fs::symlink_metadata(hook_p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            let label = hook_p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("host_hook");
            if let Ok(art) = snapshot_artifact("host_hook", label, hook_p, false) {
                artifacts.push(art);
            }
        }
    }

    let ts = now_epoch_ms();
    let manifest = DefensePinManifest {
        schema_version: "1.0".to_string(),
        version: version.to_string(),
        created_ms: ts,
        updated_ms: ts,
        hardening_level: LEVEL_L0_STANDARD.to_string(),
        bin_dir: bin_dir.display().to_string(),
        vesper_bin: vesper_bin.display().to_string(),
        policy_path: policy_path.map(|p| p.display().to_string()),
        rule_ledger_path: rule_ledger_path.map(|p| p.display().to_string()),
        primary_pin_path: primary_pin.display().to_string(),
        mirror_pin_paths: mirrors,
        preset: preset.to_string(),
        commands: commands.to_vec(),
        artifacts,
    };

    if !dry_run {
        write_pin_manifest_files(&manifest)?;
    }
    Ok(manifest)
}

fn find_pin_in_path_env() -> Option<PathBuf> {
    let path_os = env::var_os("PATH")?;
    for dir in env::split_paths(&path_os) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(BIN_DIR_PIN_FILENAME);
        if fs::symlink_metadata(&cand).is_ok() {
            return Some(cand);
        }
    }
    None
}

#[derive(Debug)]
enum ResolvedPinLocation {
    ExplicitMissing(PathBuf),
    Found(PathBuf),
    NoneConfigured,
}

fn resolve_pin_location(
    explicit_pin_file: Option<&Path>,
    explicit_bin_dir: Option<&Path>,
    state_dir: &Path,
    allow_global_home_fallback: bool,
) -> ResolvedPinLocation {
    if let Some(pf) = explicit_pin_file {
        if fs::symlink_metadata(pf).is_ok() {
            return ResolvedPinLocation::Found(pf.to_path_buf());
        }
        return ResolvedPinLocation::ExplicitMissing(pf.to_path_buf());
    }
    if let Some(env_pf) = env::var_os("VESPER_DEFENSE_PIN_FILE").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_pf);
        if fs::symlink_metadata(&p).is_ok() {
            return ResolvedPinLocation::Found(p);
        }
        return ResolvedPinLocation::ExplicitMissing(p);
    }
    if let Some(bd) = explicit_bin_dir {
        let p = bd.join(BIN_DIR_PIN_FILENAME);
        if fs::symlink_metadata(&p).is_ok() {
            return ResolvedPinLocation::Found(p);
        }
    }
    let state_cand = state_dir.join(STATE_PIN_FILENAME);
    if fs::symlink_metadata(&state_cand).is_ok() {
        return ResolvedPinLocation::Found(state_cand);
    }
    if let Some(path_cand) = find_pin_in_path_env() {
        return ResolvedPinLocation::Found(path_cand);
    }
    if allow_global_home_fallback {
        let home_opt = env::var_os("VESPER_DOCTOR_PROBE_HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("VESPER_HOME_OVERRIDE").filter(|v| !v.is_empty()))
            .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from);
        if let Some(h) = home_opt {
            let home_cand = h.join(".vesper").join(STATE_PIN_FILENAME);
            if fs::symlink_metadata(&home_cand).is_ok() {
                return ResolvedPinLocation::Found(home_cand);
            }
        }
    }
    ResolvedPinLocation::NoneConfigured
}

fn load_pin_manifest(pin_path: &Path) -> Result<(DefensePinManifest, Vec<u8>, u32), String> {
    ensure_no_symlink_components(pin_path)
        .map_err(|e| format!("Refusing symlinked pin path '{}': {e}", pin_path.display()))?;
    let meta = fs::symlink_metadata(pin_path)
        .map_err(|e| format!("Unable to stat pin file '{}': {e}", pin_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Defense pin '{}' is a symlink or non-regular file.",
            pin_path.display()
        ));
    }
    let raw = read_bytes_nofollow(pin_path)
        .map_err(|e| format!("Unable to read pin file '{}': {e}", pin_path.display()))?;
    let manifest: DefensePinManifest = serde_json::from_slice(&raw)
        .map_err(|e| format!("Corrupt defense pin JSON '{}': {e}", pin_path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    Ok((manifest, raw, mode))
}

pub fn evaluate_audit(
    version: &str,
    explicit_bin_dir: Option<&Path>,
    explicit_policy: Option<&Path>,
    explicit_rule_ledger: Option<&Path>,
    explicit_pin_file: Option<&Path>,
    state_dir: &Path,
    allow_global_home_fallback: bool,
) -> AuditReport {
    let resolved = resolve_pin_location(
        explicit_pin_file,
        explicit_bin_dir,
        state_dir,
        allow_global_home_fallback,
    );

    let pin_path = match resolved {
        ResolvedPinLocation::NoneConfigured => {
            return AuditReport {
                ok: false,
                schema_version: "1.0",
                version: version.to_string(),
                status: "UNPINNED",
                pin_file: None,
                hardening_level: LEVEL_L0_STANDARD.to_string(),
                checked_files: 0,
                drifted_files: Vec::new(),
                reason: Some(
                    "No defense_pin.json found; run 'vesper activate --shims' or 'vesper shims install' first."
                        .to_string(),
                ),
            };
        }
        ResolvedPinLocation::ExplicitMissing(missing_p) => {
            let reason = if explicit_pin_file.is_some()
                && env::var_os("VESPER_DEFENSE_PIN_FILE").is_none()
            {
                // Explicit `--pin-file` pointing to missing file -> UNPINNED or DRIFTED
                return AuditReport {
                    ok: false,
                    schema_version: "1.0",
                    version: version.to_string(),
                    status: "UNPINNED",
                    pin_file: Some(missing_p.display().to_string()),
                    hardening_level: LEVEL_L0_STANDARD.to_string(),
                    checked_files: 0,
                    drifted_files: vec![DriftedArtifact {
                        kind: "defense_pin".to_string(),
                        name: "defense_pin.json".to_string(),
                        path: missing_p.display().to_string(),
                        reason: "missing_pin_file".to_string(),
                        expected_sha256: None,
                        actual_sha256: None,
                        expected_mode: None,
                        actual_mode: None,
                    }],
                    reason: Some(format!(
                        "Defense pin file not found at '{}'.",
                        missing_p.display()
                    )),
                };
            } else {
                format!(
                    "Pinned VESPER_DEFENSE_PIN_FILE '{}' is missing or deleted.",
                    missing_p.display()
                )
            };
            return AuditReport {
                ok: false,
                schema_version: "1.0",
                version: version.to_string(),
                status: "DRIFTED",
                pin_file: Some(missing_p.display().to_string()),
                hardening_level: LEVEL_L0_STANDARD.to_string(),
                checked_files: 1,
                drifted_files: vec![DriftedArtifact {
                    kind: "defense_pin".to_string(),
                    name: "defense_pin.json".to_string(),
                    path: missing_p.display().to_string(),
                    reason: "missing_pin_file".to_string(),
                    expected_sha256: None,
                    actual_sha256: None,
                    expected_mode: None,
                    actual_mode: None,
                }],
                reason: Some(reason),
            };
        }
        ResolvedPinLocation::Found(p) => p,
    };

    let (manifest, loaded_pin_bytes, pin_mode) = match load_pin_manifest(&pin_path) {
        Ok(t) => t,
        Err(err) => {
            return AuditReport {
                ok: false,
                schema_version: "1.0",
                version: version.to_string(),
                status: "DRIFTED",
                pin_file: Some(pin_path.display().to_string()),
                hardening_level: LEVEL_L0_STANDARD.to_string(),
                checked_files: 1,
                drifted_files: vec![DriftedArtifact {
                    kind: "defense_pin".to_string(),
                    name: "defense_pin.json".to_string(),
                    path: pin_path.display().to_string(),
                    reason: err.clone(),
                    expected_sha256: None,
                    actual_sha256: None,
                    expected_mode: None,
                    actual_mode: None,
                }],
                reason: Some(err),
            };
        }
    };

    let mut drifted: Vec<DriftedArtifact> = Vec::new();
    let mut checked_files = 1usize; // includes loaded pin file itself
    let is_hardened = matches!(
        manifest.hardening_level.as_str(),
        LEVEL_L1_READONLY | LEVEL_L2_IMMUTABLE
    );

    if is_hardened && (pin_mode & 0o222) != 0 {
        drifted.push(DriftedArtifact {
            kind: "defense_pin".to_string(),
            name: "defense_pin.json".to_string(),
            path: pin_path.display().to_string(),
            reason: "hardened_pin_writable".to_string(),
            expected_sha256: None,
            actual_sha256: None,
            expected_mode: Some("0444".to_string()),
            actual_mode: Some(format_mode_octal(pin_mode)),
        });
    }

    // Verify all mirror/primary pin copies stay identical and present
    let loaded_pin_sha = sha256_hex(&loaded_pin_bytes);
    let mut all_pin_paths = vec![PathBuf::from(&manifest.primary_pin_path)];
    for mp in &manifest.mirror_pin_paths {
        let p = PathBuf::from(mp);
        if !all_pin_paths.contains(&p) {
            all_pin_paths.push(p);
        }
    }
    for peer_pin in &all_pin_paths {
        if peer_pin == &pin_path {
            continue;
        }
        checked_files += 1;
        match fs::symlink_metadata(peer_pin) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
                match read_bytes_nofollow(peer_pin) {
                    Ok(b) => {
                        let actual_sha = sha256_hex(&b);
                        if actual_sha != loaded_pin_sha {
                            drifted.push(DriftedArtifact {
                                kind: "defense_pin".to_string(),
                                name: "defense_pin_mirror".to_string(),
                                path: peer_pin.display().to_string(),
                                reason: "pin_mirror_sha256_mismatch".to_string(),
                                expected_sha256: Some(loaded_pin_sha.clone()),
                                actual_sha256: Some(actual_sha),
                                expected_mode: None,
                                actual_mode: Some(format_mode_octal(m.permissions().mode())),
                            });
                        } else if is_hardened && (m.permissions().mode() & 0o222) != 0 {
                            drifted.push(DriftedArtifact {
                                kind: "defense_pin".to_string(),
                                name: "defense_pin_mirror".to_string(),
                                path: peer_pin.display().to_string(),
                                reason: "hardened_pin_mirror_writable".to_string(),
                                expected_sha256: Some(loaded_pin_sha.clone()),
                                actual_sha256: Some(actual_sha),
                                expected_mode: Some("0444".to_string()),
                                actual_mode: Some(format_mode_octal(m.permissions().mode())),
                            });
                        }
                    }
                    Err(e) => {
                        drifted.push(DriftedArtifact {
                            kind: "defense_pin".to_string(),
                            name: "defense_pin_mirror".to_string(),
                            path: peer_pin.display().to_string(),
                            reason: format!("unreadable_pin_mirror: {e}"),
                            expected_sha256: Some(loaded_pin_sha.clone()),
                            actual_sha256: None,
                            expected_mode: None,
                            actual_mode: None,
                        });
                    }
                }
            }
            _ => {
                drifted.push(DriftedArtifact {
                    kind: "defense_pin".to_string(),
                    name: "defense_pin_mirror".to_string(),
                    path: peer_pin.display().to_string(),
                    reason: "missing_or_symlink_pin_mirror".to_string(),
                    expected_sha256: Some(loaded_pin_sha.clone()),
                    actual_sha256: None,
                    expected_mode: None,
                    actual_mode: None,
                });
            }
        }
    }

    if let Some(exp_pol) = explicit_policy {
        let exp_s = exp_pol.display().to_string();
        if manifest.policy_path.as_deref() != Some(exp_s.as_str()) {
            drifted.push(DriftedArtifact {
                kind: "policy".to_string(),
                name: "protected_paths".to_string(),
                path: exp_s,
                reason: "explicit_policy_path_not_matching_pin".to_string(),
                expected_sha256: None,
                actual_sha256: None,
                expected_mode: None,
                actual_mode: None,
            });
        }
    }

    if let Some(exp_led) = explicit_rule_ledger {
        let exp_s = exp_led.display().to_string();
        if manifest.rule_ledger_path.as_deref() != Some(exp_s.as_str()) {
            drifted.push(DriftedArtifact {
                kind: "rule_ledger".to_string(),
                name: "rule_ledger".to_string(),
                path: exp_s,
                reason: "explicit_rule_ledger_path_not_matching_pin".to_string(),
                expected_sha256: None,
                actual_sha256: None,
                expected_mode: None,
                actual_mode: None,
            });
        }
    }

    for art in &manifest.artifacts {
        checked_files += 1;
        let art_path = Path::new(&art.path);
        if let Err(e) = ensure_no_symlink_components(art_path) {
            drifted.push(DriftedArtifact {
                kind: art.kind.clone(),
                name: art.name.clone(),
                path: art.path.clone(),
                reason: format!("symlink_component: {e}"),
                expected_sha256: Some(art.sha256.clone()),
                actual_sha256: None,
                expected_mode: Some(art.expected_mode.clone()),
                actual_mode: None,
            });
            continue;
        }
        let meta = match fs::symlink_metadata(art_path) {
            Ok(m) => m,
            Err(_) => {
                drifted.push(DriftedArtifact {
                    kind: art.kind.clone(),
                    name: art.name.clone(),
                    path: art.path.clone(),
                    reason: "missing".to_string(),
                    expected_sha256: Some(art.sha256.clone()),
                    actual_sha256: None,
                    expected_mode: Some(art.expected_mode.clone()),
                    actual_mode: None,
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            drifted.push(DriftedArtifact {
                kind: art.kind.clone(),
                name: art.name.clone(),
                path: art.path.clone(),
                reason: "not_regular_file_or_symlink".to_string(),
                expected_sha256: Some(art.sha256.clone()),
                actual_sha256: None,
                expected_mode: Some(art.expected_mode.clone()),
                actual_mode: None,
            });
            continue;
        }

        let actual_mode_num = meta.permissions().mode() & 0o777;
        let actual_mode_str = format_mode_octal(actual_mode_num);

        let bytes = match read_bytes_nofollow(art_path) {
            Ok(b) => b,
            Err(e) => {
                drifted.push(DriftedArtifact {
                    kind: art.kind.clone(),
                    name: art.name.clone(),
                    path: art.path.clone(),
                    reason: format!("unreadable: {e}"),
                    expected_sha256: Some(art.sha256.clone()),
                    actual_sha256: None,
                    expected_mode: Some(art.expected_mode.clone()),
                    actual_mode: Some(actual_mode_str),
                });
                continue;
            }
        };

        let actual_sha = sha256_hex(&bytes);
        if actual_sha != art.sha256 {
            drifted.push(DriftedArtifact {
                kind: art.kind.clone(),
                name: art.name.clone(),
                path: art.path.clone(),
                reason: "sha256_mismatch".to_string(),
                expected_sha256: Some(art.sha256.clone()),
                actual_sha256: Some(actual_sha),
                expected_mode: Some(art.expected_mode.clone()),
                actual_mode: Some(actual_mode_str),
            });
            continue;
        }

        if let Some(exp_mode_num) = parse_mode_octal(&art.expected_mode) {
            if actual_mode_num != exp_mode_num {
                drifted.push(DriftedArtifact {
                    kind: art.kind.clone(),
                    name: art.name.clone(),
                    path: art.path.clone(),
                    reason: "permission_mode_drift".to_string(),
                    expected_sha256: Some(art.sha256.clone()),
                    actual_sha256: Some(actual_sha),
                    expected_mode: Some(art.expected_mode.clone()),
                    actual_mode: Some(actual_mode_str),
                });
                continue;
            }
        }
        if art.executable && (actual_mode_num & 0o111) == 0 {
            drifted.push(DriftedArtifact {
                kind: art.kind.clone(),
                name: art.name.clone(),
                path: art.path.clone(),
                reason: "missing_executable_permission".to_string(),
                expected_sha256: Some(art.sha256.clone()),
                actual_sha256: Some(actual_sha),
                expected_mode: Some(art.expected_mode.clone()),
                actual_mode: Some(actual_mode_str),
            });
        }
    }

    let ok = drifted.is_empty();
    AuditReport {
        ok,
        schema_version: "1.0",
        version: version.to_string(),
        status: if ok { "HEALTHY" } else { "DRIFTED" },
        pin_file: Some(pin_path.display().to_string()),
        hardening_level: manifest.hardening_level,
        checked_files,
        reason: if ok {
            None
        } else {
            Some(format!(
                "{} pinned defense artifact(s) drifted, missing, or tampered.",
                drifted.len()
            ))
        },
        drifted_files: drifted,
    }
}

pub fn run_audit_command(
    version: &str,
    bin_dir: Option<&Path>,
    policy: Option<&Path>,
    rule_ledger: Option<&Path>,
    pin_file: Option<&Path>,
    state_dir: &Path,
    allow_global_home_fallback: bool,
    as_json: bool,
) -> ExitCode {
    let rep = evaluate_audit(
        version,
        bin_dir,
        policy,
        rule_ledger,
        pin_file,
        state_dir,
        allow_global_home_fallback,
    );
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "VesperOS Defense Audit: {} (level={}, checked={}, drifted={})",
            rep.status,
            rep.hardening_level,
            rep.checked_files,
            rep.drifted_files.len()
        );
        if let Some(ref pf) = rep.pin_file {
            println!("  pin_file : {pf}");
        }
        if let Some(ref r) = rep.reason {
            println!("  detail   : {r}");
        }
        for d in &rep.drifted_files {
            println!("  - [{}] {} ({}): {}", d.kind, d.name, d.path, d.reason);
        }
    }
    if rep.ok && rep.status == "HEALTHY" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

pub fn probe_doctor_defense_integrity(
    version: &str,
    state_dir: &Path,
    allow_global_home_fallback: bool,
    scrub_fn: fn(&str) -> String,
) -> (bool, Option<String>, Value) {
    let resolved = resolve_pin_location(None, None, state_dir, allow_global_home_fallback);
    if matches!(resolved, ResolvedPinLocation::NoneConfigured) {
        return (
            true,
            None,
            json!({
                "active": false,
                "ok": true,
                "status": "UNPINNED",
                "hardening_level": LEVEL_L0_STANDARD,
                "pin_file": Value::Null,
                "checked_files": 0,
                "drifted_files": [],
            }),
        );
    }

    let rep = evaluate_audit(
        version,
        None,
        None,
        None,
        None,
        state_dir,
        allow_global_home_fallback,
    );
    let scrubbed_pin = rep.pin_file.as_deref().map(scrub_fn);
    let scrubbed_drifted: Vec<Value> = rep
        .drifted_files
        .iter()
        .map(|d| {
            json!({
                "kind": d.kind,
                "name": d.name,
                "path": scrub_fn(&d.path),
                "reason": d.reason,
                "expected_mode": d.expected_mode,
                "actual_mode": d.actual_mode,
            })
        })
        .collect();

    if rep.ok && rep.status == "HEALTHY" {
        (
            true,
            None,
            json!({
                "active": true,
                "ok": true,
                "status": "HEALTHY",
                "hardening_level": rep.hardening_level,
                "pin_file": scrubbed_pin,
                "checked_files": rep.checked_files,
                "drifted_files": [],
            }),
        )
    } else {
        let warn_msg = format!(
            "WARN: Defense integrity DRIFTED ({} pinned file(s) tampered or missing).",
            rep.drifted_files.len().max(1)
        );
        (
            false,
            Some(warn_msg),
            json!({
                "active": true,
                "ok": false,
                "status": "DRIFTED",
                "hardening_level": rep.hardening_level,
                "pin_file": scrubbed_pin,
                "checked_files": rep.checked_files,
                "drifted_files": scrubbed_drifted,
            }),
        )
    }
}

pub fn apply_os_immutable_flag(path: &Path) -> Result<(), String> {
    if env::var_os("VESPER_TEST_FORCE_IMMUTABLE_FAIL").is_some_and(|v| v == "1") {
        return Err(
            "OS immutable flag unavailable (EPERM: Operation not permitted in unprivileged sandbox)"
                .to_string(),
        );
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacMetadataExt;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("chflags stat failed on '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing chflags on symlink '{}'", path.display()));
        }
        let cur_flags = meta.st_flags();
        let cstr = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "invalid path with NUL byte".to_string())?;
        let rc = unsafe { libc::chflags(cstr.as_ptr(), cur_flags | libc::UF_IMMUTABLE) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        return Err(format!("chflags uchg failed: {err}"));
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
        const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
        const FS_IMMUTABLE_FL: libc::c_long = 0x0000_0010;

        if let Ok(file) = fs::OpenOptions::new().read(true).open(path) {
            let mut flags: libc::c_long = 0;
            let grc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) };
            if grc == 0 {
                let new_flags: libc::c_long = flags | FS_IMMUTABLE_FL;
                let src = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_SETFLAGS, &new_flags) };
                if src == 0 {
                    return Ok(());
                }
                let io_err = std::io::Error::last_os_error();
                return Err(format!("FS_IOC_SETFLAGS (+i) failed: {io_err}"));
            }
        }

        // Fallback to `chattr +i` binary if ioctl signature differed on arch
        match Command::new("chattr").arg("+i").arg(path).output() {
            Ok(out) if out.status.success() => return Ok(()),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!(
                    "chattr +i exited {}: {}",
                    out.status.code().unwrap_or(1),
                    if stderr.is_empty() {
                        "Operation not permitted"
                    } else {
                        &stderr
                    }
                ));
            }
            Err(err) => {
                return Err(format!("chattr +i unavailable: {err}"));
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        Err("OS immutable flags are not supported on this platform".to_string())
    }
}

pub fn clear_os_immutable_flag(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacMetadataExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() {
                let cur_flags = meta.st_flags();
                if (cur_flags & libc::UF_IMMUTABLE) != 0 {
                    if let Ok(cstr) = CString::new(path.as_os_str().as_bytes()) {
                        let rc = unsafe {
                            libc::chflags(cstr.as_ptr(), cur_flags & !libc::UF_IMMUTABLE)
                        };
                        if rc != 0 {
                            let err = std::io::Error::last_os_error();
                            return Err(format!("chflags nouchg failed: {err}"));
                        }
                    }
                }
            }
        }
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
        const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
        const FS_IMMUTABLE_FL: libc::c_long = 0x0000_0010;

        if let Ok(file) = fs::OpenOptions::new().read(true).open(path) {
            let mut flags: libc::c_long = 0;
            if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) } == 0
                && (flags & FS_IMMUTABLE_FL) != 0
            {
                let new_flags = flags & !FS_IMMUTABLE_FL;
                if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_SETFLAGS, &new_flags) } == 0 {
                    return Ok(());
                }
            }
        }
        let _ = Command::new("chattr").arg("-i").arg(path).output();
        return Ok(());
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestedHardenLevel {
    L1Readonly,
    L2Immutable,
}

impl RequestedHardenLevel {
    fn parse(raw: &str) -> Result<(Self, String), String> {
        let trimmed = raw.trim().to_ascii_lowercase();
        match trimmed.as_str() {
            "l1" | "readonly" | "standard" => Ok((Self::L1Readonly, trimmed)),
            "l2" | "immutable" => Ok((Self::L2Immutable, trimmed)),
            other => Err(format!(
                "Invalid --level '{other}': expected 'l1', 'readonly', or 'immutable'."
            )),
        }
    }
}

pub fn execute_harden(
    version: &str,
    level_raw: &str,
    unlock: bool,
    explicit_bin_dir: Option<&Path>,
    explicit_pin_file: Option<&Path>,
    state_dir: &Path,
    allow_global_home_fallback: bool,
) -> Result<HardenReport, String> {
    let resolved = resolve_pin_location(
        explicit_pin_file,
        explicit_bin_dir,
        state_dir,
        allow_global_home_fallback,
    );
    let pin_path = match resolved {
        ResolvedPinLocation::Found(p) => p,
        ResolvedPinLocation::ExplicitMissing(p) => {
            return Err(format!(
                "Defense pin file '{}' does not exist; run 'vesper activate --shims' or 'vesper shims install' first.",
                p.display()
            ));
        }
        ResolvedPinLocation::NoneConfigured => {
            return Err(
                "No defense_pin.json found; run 'vesper activate --shims' or 'vesper shims install' first."
                    .to_string(),
            );
        }
    };

    let (mut manifest, _, _) = load_pin_manifest(&pin_path)?;

    let mut all_pin_paths = vec![PathBuf::from(&manifest.primary_pin_path)];
    for mp in &manifest.mirror_pin_paths {
        let p = PathBuf::from(mp);
        if !all_pin_paths.contains(&p) {
            all_pin_paths.push(p);
        }
    }
    if !all_pin_paths.contains(&pin_path) {
        all_pin_paths.push(pin_path.clone());
    }

    if unlock {
        let mut unlocked_files = Vec::new();
        let mut seen = HashSet::new();

        for pf in &all_pin_paths {
            if fs::symlink_metadata(pf).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
                let _ = clear_os_immutable_flag(pf);
                let _ = fs::set_permissions(pf, fs::Permissions::from_mode(0o600));
            }
        }

        for art in &mut manifest.artifacts {
            if matches!(
                art.kind.as_str(),
                "shim" | "policy" | "rule_ledger" | "host_hook"
            ) {
                let p = PathBuf::from(&art.path);
                if !seen.insert(art.path.clone()) {
                    continue;
                }
                if fs::symlink_metadata(&p)
                    .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                {
                    let _ = clear_os_immutable_flag(&p);
                    let restore_mode = if art.executable || art.kind == "shim" {
                        0o755
                    } else if art.kind == "host_hook" {
                        0o600
                    } else {
                        let base = parse_mode_octal(&art.unlocked_mode).unwrap_or(0o644);
                        base | 0o200
                    };
                    fs::set_permissions(&p, fs::Permissions::from_mode(restore_mode)).map_err(
                        |e| format!("Failed to restore permissions on '{}': {e}", p.display()),
                    )?;
                    let mode_s = format_mode_octal(restore_mode);
                    art.expected_mode = mode_s.clone();
                    art.unlocked_mode = mode_s;
                    unlocked_files.push(art.path.clone());
                }
            }
        }

        manifest.hardening_level = LEVEL_L0_STANDARD.to_string();
        manifest.updated_ms = now_epoch_ms();
        write_pin_manifest_files(&manifest)?;
        for pf in &all_pin_paths {
            if pf.is_file() {
                unlocked_files.push(pf.display().to_string());
            }
        }

        return Ok(HardenReport {
            ok: true,
            schema_version: "1.0",
            version: version.to_string(),
            action: "unlock",
            pin_file: pin_path.display().to_string(),
            requested_level: "unlock".to_string(),
            effective_level: LEVEL_L0_STANDARD.to_string(),
            degraded: false,
            reason: None,
            hardened_files: unlocked_files,
        });
    }

    let (req_level, req_label) = RequestedHardenLevel::parse(level_raw)?;

    // Refuse to bless/lock tampered or missing defense artifacts!
    let pre_audit = evaluate_audit(
        version,
        explicit_bin_dir,
        None,
        None,
        Some(&pin_path),
        state_dir,
        allow_global_home_fallback,
    );
    if !pre_audit.ok {
        return Err(format!(
            "Refusing to harden drifted defense state ({}): run 'vesper audit' to inspect.",
            pre_audit
                .reason
                .unwrap_or_else(|| "integrity check failed".to_string())
        ));
    }

    // Step 1: Temporarily clear immutable flags on targets + pins so L1 chmod + pin update succeed idempotently
    for pf in &all_pin_paths {
        if fs::symlink_metadata(pf).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            let _ = clear_os_immutable_flag(pf);
            let _ = fs::set_permissions(pf, fs::Permissions::from_mode(0o600));
        }
    }

    let mut target_files: Vec<(PathBuf, u32)> = Vec::new();
    let mut seen_paths = HashSet::new();
    for art in &mut manifest.artifacts {
        let target_mode_opt = match art.kind.as_str() {
            "shim" => Some(0o555),
            "policy" | "rule_ledger" => Some(0o444),
            _ => None,
        };
        if let Some(tmode) = target_mode_opt {
            let p = PathBuf::from(&art.path);
            let _ = clear_os_immutable_flag(&p);
            fs::set_permissions(&p, fs::Permissions::from_mode(tmode))
                .map_err(|e| format!("Failed to set {:04o} on '{}': {e}", tmode, p.display()))?;
            art.expected_mode = format_mode_octal(tmode);
            if seen_paths.insert(p.clone()) {
                target_files.push((p, tmode));
            }
        }
    }

    // Step 2: If L2 immutable was requested, attempt OS immutable flag on target files first
    let mut effective_level = LEVEL_L1_READONLY.to_string();
    let mut degraded = false;
    let mut degrade_reason: Option<String> = None;
    let mut immutable_applied: Vec<PathBuf> = Vec::new();

    if req_level == RequestedHardenLevel::L2Immutable {
        let mut imm_err: Option<String> = None;
        for (p, _) in &target_files {
            match apply_os_immutable_flag(p) {
                Ok(()) => immutable_applied.push(p.clone()),
                Err(err) => {
                    imm_err = Some(err);
                    break;
                }
            }
        }
        if let Some(err_msg) = imm_err {
            // Roll back partial immutable flags so all files stay in uniform L1_READONLY state
            for p in &immutable_applied {
                let _ = clear_os_immutable_flag(p);
            }
            immutable_applied.clear();
            effective_level = LEVEL_L1_READONLY.to_string();
            degraded = true;
            degrade_reason = Some(err_msg);
        } else {
            effective_level = LEVEL_L2_IMMUTABLE.to_string();
        }
    }

    // Step 3: Persist updated hardening_level + expected_mode to defense_pin.json (and mirrors), then lock pins to 0o444 (+ immutable if L2 succeeded)
    manifest.hardening_level = effective_level.clone();
    manifest.updated_ms = now_epoch_ms();
    write_pin_manifest_files(&manifest)?;

    let mut hardened_list: Vec<String> = target_files
        .iter()
        .map(|(p, _)| p.display().to_string())
        .collect();

    for pf in &all_pin_paths {
        if fs::symlink_metadata(pf).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            fs::set_permissions(pf, fs::Permissions::from_mode(0o444)).map_err(|e| {
                format!(
                    "Failed to lock defense pin '{}' to 0444: {e}",
                    pf.display()
                )
            })?;
            if effective_level == LEVEL_L2_IMMUTABLE {
                if let Err(err_msg) = apply_os_immutable_flag(pf) {
                    // Honestly degrade if pin file sits on a different tmpfs/overlayfs that rejects immutable flags
                    for p in &immutable_applied {
                        let _ = clear_os_immutable_flag(p);
                    }
                    for opf in &all_pin_paths {
                        let _ = clear_os_immutable_flag(opf);
                        let _ = fs::set_permissions(opf, fs::Permissions::from_mode(0o600));
                    }
                    effective_level = LEVEL_L1_READONLY.to_string();
                    degraded = true;
                    degrade_reason = Some(err_msg);
                    manifest.hardening_level = effective_level.clone();
                    write_pin_manifest_files(&manifest)?;
                    for opf in &all_pin_paths {
                        if opf.is_file() {
                            fs::set_permissions(opf, fs::Permissions::from_mode(0o444)).map_err(
                                |e| {
                                    format!(
                                        "Failed to lock defense pin '{}' to 0444: {e}",
                                        opf.display()
                                    )
                                },
                            )?;
                        }
                    }
                    break;
                }
            }
        }
    }

    for pf in &all_pin_paths {
        let s = pf.display().to_string();
        if pf.is_file() && !hardened_list.contains(&s) {
            hardened_list.push(s);
        }
    }

    Ok(HardenReport {
        ok: true,
        schema_version: "1.0",
        version: version.to_string(),
        action: "harden",
        pin_file: pin_path.display().to_string(),
        requested_level: req_label,
        effective_level,
        degraded,
        reason: degrade_reason,
        hardened_files: hardened_list,
    })
}

pub fn run_harden_command(
    version: &str,
    level: &str,
    unlock: bool,
    bin_dir: Option<&Path>,
    pin_file: Option<&Path>,
    state_dir: &Path,
    allow_global_home_fallback: bool,
    as_json: bool,
) -> ExitCode {
    match execute_harden(
        version,
        level,
        unlock,
        bin_dir,
        pin_file,
        state_dir,
        allow_global_home_fallback,
    ) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else if rep.action == "unlock" {
                println!(
                    "VesperOS Harden: UNLOCKED ({} file(s) restored to owner-writable)",
                    rep.hardened_files.len()
                );
            } else {
                println!(
                    "VesperOS Harden: {} (requested={}, degraded={}, files={})",
                    rep.effective_level,
                    rep.requested_level,
                    rep.degraded,
                    rep.hardened_files.len()
                );
                if let Some(ref r) = rep.reason {
                    println!("  degraded_reason: {r}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": err,
                        "error_type": "HardenError",
                    })
                );
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::from(1)
        }
    }
}
