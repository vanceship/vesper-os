//! Pure-Rust Host Lifecycle Commands (`vesper activate`, `vesper deactivate`, `vesper uninstall`).
//!
//! Performs additive non-destructive JSON merges on Claude Code (`~/.claude/settings.json`) and
//! Cursor (`~/.cursor/hooks.json`) with `0600` atomic writes, `0600` pre-modification backups,
//! strict symlink refusal (`exit 2`), and safe non-destructive uninstallation preserving
//! `<state_dir>` user data by default unless `--purge-data` is explicitly passed.

use std::env;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Map, Value};
use vesper_core::fs_safe::{
    atomic_write_0600, ensure_no_symlink_components, ensure_secure_dir, read_bytes_nofollow,
};

use crate::defense_cmd::{clear_os_immutable_flag, BIN_DIR_PIN_FILENAME};
use crate::shims_cmd::{
    execute_shims_install, is_vesper_managed_shim, remove_profile_marker_blocks,
    remove_vesper_shims_in_dir, ShimInstallOptions, ShimInstallReport, ShimUninstallReport,
};

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostSelection {
    Claude,
    Cursor,
    All,
    None,
}

impl HostSelection {
    pub fn parse(raw: &str) -> Result<Self, LifecycleError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "cursor" => Ok(Self::Cursor),
            "all" => Ok(Self::All),
            "none" | "shims" | "shims-only" => Ok(Self::None),
            other => Err(LifecycleError::config(format!(
                "Invalid --host value '{other}': expected 'claude', 'cursor', 'all', or 'none'."
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::All => "all",
            Self::None => "none",
        }
    }

    pub fn includes_claude(self) -> bool {
        matches!(self, Self::Claude | Self::All)
    }

    pub fn includes_cursor(self) -> bool {
        matches!(self, Self::Cursor | Self::All)
    }
}

#[derive(Debug, Clone)]
pub struct LifecycleError {
    pub message: String,
    pub error_type: &'static str,
    pub exit_code: u8,
}

impl LifecycleError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            error_type: "LifecycleConfigError",
            exit_code: 2,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivateHostTargetReport {
    pub selected: bool,
    pub config_path: String,
    pub existed_before: bool,
    pub changed: bool,
    pub already_active: bool,
    pub backup_path: Option<String>,
    pub mode_octal: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivateTargets {
    pub claude: ActivateHostTargetReport,
    pub cursor: ActivateHostTargetReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivateReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub action: &'static str,
    pub dry_run: bool,
    pub host: &'static str,
    pub home: String,
    pub bin_path: String,
    pub state_dir: String,
    pub targets: ActivateTargets,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shims: Option<ShimInstallReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeactivateHostTargetReport {
    pub selected: bool,
    pub config_path: String,
    pub existed_before: bool,
    pub changed: bool,
    pub already_inactive: bool,
    pub mode_octal: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeactivateTargets {
    pub claude: DeactivateHostTargetReport,
    pub cursor: DeactivateHostTargetReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeactivateReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub action: &'static str,
    pub dry_run: bool,
    pub host: &'static str,
    pub home: String,
    pub state_dir: String,
    pub already_inactive: bool,
    pub targets: DeactivateTargets,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shims: Option<ShimUninstallReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub action: &'static str,
    pub dry_run: bool,
    pub purge_data: bool,
    pub home: String,
    pub bin_dir: String,
    pub state_dir: String,
    pub deactivated: DeactivateTargets,
    pub removed_paths: Vec<String>,
    pub state_data_preserved: bool,
    pub state_data_purged: bool,
}

fn normalize_preserving_symlinks(raw: &Path) -> PathBuf {
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(raw)
    };
    let mut out = PathBuf::new();
    let mut hit_symlink = false;
    for comp in abs.components() {
        if hit_symlink {
            out.push(comp.as_os_str());
            continue;
        }
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => {
                out.push(other.as_os_str());
                if out != Path::new("/")
                    && out != Path::new("/tmp")
                    && out != Path::new("/var")
                    && fs::symlink_metadata(&out).is_ok_and(|m| m.file_type().is_symlink())
                {
                    hit_symlink = true;
                }
            }
        }
    }
    out
}

fn validate_directory_path(path: &Path, label: &str) -> Result<(), LifecycleError> {
    ensure_no_symlink_components(path).map_err(|e| {
        LifecycleError::config(format!("Refusing unsafe {label} '{}': {e}", path.display()))
    })?;
    for ancestor in path.ancestors() {
        match fs::metadata(ancestor) {
            Ok(meta) if !meta.is_dir() => {
                return Err(LifecycleError::config(format!(
                    "{label} path is not a directory: {}",
                    ancestor.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(LifecycleError::config(format!(
                    "Invalid {label} '{}': {err}", ancestor.display()
                )));
            }
        }
    }
    Ok(())
}

fn resolve_lifecycle_home(explicit_home: Option<&Path>) -> Result<PathBuf, LifecycleError> {
    let raw = if let Some(h) = explicit_home {
        h.to_path_buf()
    } else if let Some(ov) = env::var_os("VESPER_HOME_OVERRIDE").filter(|v| !v.is_empty()) {
        PathBuf::from(ov)
    } else if let Some(hm) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(hm)
    } else {
        return Err(LifecycleError::config(
            "Unable to resolve target home directory (pass --home or set HOME).",
        ));
    };

    if raw.as_os_str().is_empty() || raw.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(LifecycleError::config("--home requires a non-empty path."));
    }

    let norm = normalize_preserving_symlinks(&raw);
    if norm == Path::new("/") {
        return Err(LifecycleError::config(
            "Refusing root '/' as target --home directory.",
        ));
    }
    validate_directory_path(&norm, "--home")?;
    Ok(norm)
}

fn resolve_lifecycle_state_dir(
    home: &Path,
    explicit_state_dir: Option<&Path>,
) -> Result<PathBuf, LifecycleError> {
    let raw = if let Some(sd) = explicit_state_dir {
        sd.to_path_buf()
    } else if let Some(env_sd) = env::var_os("VESPER_STATE_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(env_sd)
    } else {
        home.join(".vesper")
    };
    let norm = normalize_preserving_symlinks(&raw);
    if norm == Path::new("/") {
        return Err(LifecycleError::config(
            "Refusing root '/' as target state directory.",
        ));
    }
    validate_directory_path(&norm, "state directory")?;
    Ok(norm)
}

fn resolve_active_vesper_bin_path(explicit_bin: Option<&Path>) -> Result<PathBuf, LifecycleError> {
    if let Some(bp) = explicit_bin {
        let s = bp.to_string_lossy();
        if s.trim().is_empty() || s.contains('\0') || s.contains('\n') || s.contains('\r') {
            return Err(LifecycleError::config(
                "--bin-path must be a valid single-line executable path.",
            ));
        }
        let abs = if bp.is_absolute() {
            bp.to_path_buf()
        } else {
            env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(bp)
        };
        return Ok(abs);
    }

    let cur_exe = env::current_exe().map_err(|e| {
        LifecycleError::config(format!("Unable to resolve active vesper executable: {e}"))
    })?;

    if let Some(arg0) = env::args_os().next() {
        let p0 = PathBuf::from(&arg0);
        let cand_opt = if p0.components().count() > 1 {
            Some(if p0.is_absolute() {
                p0
            } else {
                env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(p0)
            })
        } else if let Some(path_var) = env::var_os("PATH") {
            env::split_paths(&path_var)
                .map(|d| d.join(&p0))
                .find(|c| c.is_file())
        } else {
            None
        };
        if let (Some(cand), Ok(exe_meta)) = (cand_opt, fs::metadata(&cur_exe)) {
            if let Ok(cand_meta) = fs::symlink_metadata(&cand) {
                if !cand_meta.file_type().is_symlink()
                    && cand_meta.dev() == exe_meta.dev()
                    && cand_meta.ino() == exe_meta.ino()
                {
                    return Ok(cand);
                }
            }
        }
    }

    Ok(cur_exe)
}

fn format_hook_command(bin_path: &Path, host: &str) -> String {
    let raw = bin_path.to_string_lossy();
    let safe_unquoted = !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'@' | b'+' | b'-')
        });
    if safe_unquoted {
        format!("{raw} hook {host}")
    } else {
        let quoted = format!("'{}'", raw.replace('\'', "'\"'\"'"));
        format!("{quoted} hook {host}")
    }
}

pub fn is_vesper_hook_command(cmd: &str) -> bool {
    if cmd.contains("redline_guard.py") {
        return true;
    }
    let normalized = cmd.replace(['\'', '"'], " ");
    let toks: Vec<&str> = normalized.split_whitespace().collect();
    for win in toks.windows(2) {
        let base = Path::new(win[0])
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if matches!(base, "vesper" | "vesper-rust" | "vesper.py") && win[1] == "hook" {
            return true;
        }
    }
    false
}

struct PreflightConfig {
    parent_dir: PathBuf,
    config_path: PathBuf,
    existed_before: bool,
    had_0600_mode: bool,
    raw_bytes: Vec<u8>,
    doc: Map<String, Value>,
}

fn preflight_host_config(
    home: &Path,
    dot_dir_name: &str,
    file_name: &str,
) -> Result<PreflightConfig, LifecycleError> {
    let parent_dir = home.join(dot_dir_name);
    let config_path = parent_dir.join(file_name);

    if let Ok(pmeta) = fs::symlink_metadata(&parent_dir) {
        if pmeta.file_type().is_symlink() {
            return Err(LifecycleError::config(format!(
                "Refusing symlinked host config directory: {}",
                parent_dir.display()
            )));
        }
        if !pmeta.is_dir() {
            return Err(LifecycleError::config(format!(
                "Host config parent path exists and is not a directory: {}",
                parent_dir.display()
            )));
        }
    }
    ensure_no_symlink_components(&parent_dir).map_err(|e| {
        LifecycleError::config(format!(
            "Refusing symlinked ancestor on '{}': {e}",
            parent_dir.display()
        ))
    })?;

    match fs::symlink_metadata(&config_path) {
        Ok(cmeta) => {
            if cmeta.file_type().is_symlink() {
                return Err(LifecycleError::config(format!(
                    "Refusing symlinked host config file: {}",
                    config_path.display()
                )));
            }
            if !cmeta.is_file() {
                return Err(LifecycleError::config(format!(
                    "Host config path exists and is not a regular file: {}",
                    config_path.display()
                )));
            }
            let raw_bytes = read_bytes_nofollow(&config_path).map_err(|e| {
                LifecycleError::config(format!(
                    "Failed to read host config '{}': {e}",
                    config_path.display()
                ))
            })?;
            let text = std::str::from_utf8(&raw_bytes).map_err(|_| {
                LifecycleError::config(format!(
                    "Host config '{}' is not valid UTF-8.",
                    config_path.display()
                ))
            })?;
            let parsed: Value = if text.trim().is_empty() {
                Value::Object(Map::new())
            } else {
                serde_json::from_str(text).map_err(|e| {
                    LifecycleError::config(format!(
                        "Host config '{}' contains malformed JSON: {e}",
                        config_path.display()
                    ))
                })?
            };
            let Value::Object(doc) = parsed else {
                return Err(LifecycleError::config(format!(
                    "Host config '{}' root must be a JSON object.",
                    config_path.display()
                )));
            };
            if let Some(hooks_val) = doc.get("hooks") {
                if !hooks_val.is_object() {
                    return Err(LifecycleError::config(format!(
                        "Host config '{}' field 'hooks' must be a JSON object.",
                        config_path.display()
                    )));
                }
            }
            let had_0600_mode = (cmeta.permissions().mode() & 0o777) == 0o600;
            Ok(PreflightConfig {
                parent_dir,
                config_path,
                existed_before: true,
                had_0600_mode,
                raw_bytes,
                doc,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(PreflightConfig {
            parent_dir,
            config_path,
            existed_before: false,
            had_0600_mode: false,
            raw_bytes: Vec::new(),
            doc: Map::new(),
        }),
        Err(err) => Err(LifecycleError::config(format!(
            "Unable to inspect host config '{}': {err}",
            config_path.display()
        ))),
    }
}

fn strip_claude_event_vesper_entries(
    arr: &[Value],
    config_path: &Path,
    event_name: &str,
) -> Result<(Vec<Value>, bool), LifecycleError> {
    let mut out = Vec::with_capacity(arr.len());
    let mut removed = false;
    for item in arr {
        let Some(obj) = item.as_object() else {
            return Err(LifecycleError::config(format!(
                "Host config '{}' hooks.{event_name} entry must be a JSON object.",
                config_path.display()
            )));
        };
        if let Some(inner_val) = obj.get("hooks") {
            let Some(inner_arr) = inner_val.as_array() else {
                return Err(LifecycleError::config(format!(
                    "Host config '{}' hooks.{event_name}[].hooks must be a JSON array.",
                    config_path.display()
                )));
            };
            let mut kept_inner = Vec::with_capacity(inner_arr.len());
            for h in inner_arr {
                let is_vesper = h
                    .as_object()
                    .and_then(|ho| ho.get("command"))
                    .and_then(Value::as_str)
                    .is_some_and(is_vesper_hook_command);
                if is_vesper {
                    removed = true;
                } else {
                    kept_inner.push(h.clone());
                }
            }
            if !kept_inner.is_empty() {
                let mut cloned = obj.clone();
                cloned.insert("hooks".to_string(), Value::Array(kept_inner));
                out.push(Value::Object(cloned));
            } else if inner_arr.is_empty() {
                out.push(item.clone());
            } else {
                removed = true;
            }
        } else if obj
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(is_vesper_hook_command)
        {
            removed = true;
        } else {
            out.push(item.clone());
        }
    }
    Ok((out, removed))
}

fn merge_claude_activate(
    orig_doc: &Map<String, Value>,
    hook_cmd: &str,
    config_path: &Path,
) -> Result<Map<String, Value>, LifecycleError> {
    let mut doc = orig_doc.clone();
    let mut hooks_map = doc
        .get("hooks")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    for (ev, matcher_opt, timeout_sec) in [
        ("PreToolUse", Some("*"), 10_i64),
        ("Stop", None, 5_i64),
    ] {
        let existing = match hooks_map.get(ev) {
            Some(Value::Array(a)) => a.as_slice(),
            Some(_) => {
                return Err(LifecycleError::config(format!(
                    "Host config '{}' hooks.{ev} must be a JSON array.",
                    config_path.display()
                )));
            }
            None => &[],
        };
        let (mut cleaned, _) = strip_claude_event_vesper_entries(existing, config_path, ev)?;
        let mut entry = Map::new();
        if let Some(m) = matcher_opt {
            entry.insert("matcher".to_string(), Value::String(m.to_string()));
        }
        entry.insert(
            "hooks".to_string(),
            Value::Array(vec![json!({
                "type": "command",
                "command": hook_cmd,
                "timeout": timeout_sec,
            })]),
        );
        cleaned.push(Value::Object(entry));
        hooks_map.insert(ev.to_string(), Value::Array(cleaned));
    }

    if let Some(Value::Array(up_arr)) = hooks_map.get("UserPromptSubmit").cloned() {
        let (cleaned_up, removed_up) =
            strip_claude_event_vesper_entries(&up_arr, config_path, "UserPromptSubmit")?;
        if removed_up {
            if cleaned_up.is_empty() {
                hooks_map.remove("UserPromptSubmit");
            } else {
                hooks_map.insert("UserPromptSubmit".to_string(), Value::Array(cleaned_up));
            }
        }
    }

    doc.insert("hooks".to_string(), Value::Object(hooks_map));
    Ok(doc)
}

fn strip_claude_deactivate(
    orig_doc: &Map<String, Value>,
    config_path: &Path,
) -> Result<(Map<String, Value>, bool), LifecycleError> {
    let mut doc = orig_doc.clone();
    let Some(hooks_obj) = doc.get("hooks").and_then(Value::as_object).cloned() else {
        return Ok((doc, false));
    };
    let mut new_hooks = Map::new();
    let mut any_removed = false;
    for (ev, val) in hooks_obj {
        if let Some(arr) = val.as_array() {
            let (cleaned, removed) = strip_claude_event_vesper_entries(arr, config_path, &ev)?;
            if removed {
                any_removed = true;
            }
            if !cleaned.is_empty() || !removed {
                new_hooks.insert(ev, Value::Array(cleaned));
            }
        } else {
            new_hooks.insert(ev, val);
        }
    }
    if any_removed && new_hooks.is_empty() {
        doc.remove("hooks");
    } else {
        doc.insert("hooks".to_string(), Value::Object(new_hooks));
    }
    Ok((doc, any_removed))
}

fn strip_cursor_event_vesper_entries(
    arr: &[Value],
    config_path: &Path,
    event_name: &str,
) -> Result<(Vec<Value>, bool), LifecycleError> {
    let mut out = Vec::with_capacity(arr.len());
    let mut removed = false;
    for item in arr {
        let Some(obj) = item.as_object() else {
            return Err(LifecycleError::config(format!(
                "Host config '{}' hooks.{event_name} entry must be a JSON object.",
                config_path.display()
            )));
        };
        if obj
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(is_vesper_hook_command)
        {
            removed = true;
            continue;
        }
        if let Some(inner_arr) = obj.get("hooks").and_then(Value::as_array) {
            let mut kept_inner = Vec::with_capacity(inner_arr.len());
            for h in inner_arr {
                let is_vesper = h
                    .as_object()
                    .and_then(|ho| ho.get("command"))
                    .and_then(Value::as_str)
                    .is_some_and(is_vesper_hook_command);
                if is_vesper {
                    removed = true;
                } else {
                    kept_inner.push(h.clone());
                }
            }
            if !kept_inner.is_empty() {
                let mut cloned = obj.clone();
                cloned.insert("hooks".to_string(), Value::Array(kept_inner));
                out.push(Value::Object(cloned));
            } else if inner_arr.is_empty() {
                out.push(item.clone());
            } else {
                removed = true;
            }
            continue;
        }
        out.push(item.clone());
    }
    Ok((out, removed))
}

fn merge_cursor_activate(
    orig_doc: &Map<String, Value>,
    hook_cmd: &str,
    config_path: &Path,
) -> Result<Map<String, Value>, LifecycleError> {
    let mut doc = orig_doc.clone();
    if !doc.contains_key("version") {
        doc.insert("version".to_string(), json!(1));
    }
    let mut hooks_map = doc
        .get("hooks")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    for ev in ["beforeShellExecution", "stop"] {
        let existing = match hooks_map.get(ev) {
            Some(Value::Array(a)) => a.as_slice(),
            Some(_) => {
                return Err(LifecycleError::config(format!(
                    "Host config '{}' hooks.{ev} must be a JSON array.",
                    config_path.display()
                )));
            }
            None => &[],
        };
        let (mut cleaned, _) = strip_cursor_event_vesper_entries(existing, config_path, ev)?;
        cleaned.push(json!({ "command": hook_cmd }));
        hooks_map.insert(ev.to_string(), Value::Array(cleaned));
    }

    doc.insert("hooks".to_string(), Value::Object(hooks_map));
    Ok(doc)
}

fn strip_cursor_deactivate(
    orig_doc: &Map<String, Value>,
    config_path: &Path,
) -> Result<(Map<String, Value>, bool), LifecycleError> {
    let mut doc = orig_doc.clone();
    let Some(hooks_obj) = doc.get("hooks").and_then(Value::as_object).cloned() else {
        return Ok((doc, false));
    };
    let mut new_hooks = Map::new();
    let mut any_removed = false;
    for (ev, val) in hooks_obj {
        if let Some(arr) = val.as_array() {
            let (cleaned, removed) = strip_cursor_event_vesper_entries(arr, config_path, &ev)?;
            if removed {
                any_removed = true;
            }
            if !cleaned.is_empty() || !removed {
                new_hooks.insert(ev, Value::Array(cleaned));
            }
        } else {
            new_hooks.insert(ev, val);
        }
    }
    doc.insert("hooks".to_string(), Value::Object(new_hooks));
    Ok((doc, any_removed))
}

fn write_timestamped_backup_0600(
    state_dir: &Path,
    prefix_label: &str,
    raw_bytes: &[u8],
) -> Result<PathBuf, LifecycleError> {
    let backup_dir = state_dir.join("backups").join("host_configs");
    ensure_secure_dir(&backup_dir).map_err(|e| {
        LifecycleError::config(format!(
            "Refusing unsafe backup directory '{}': {e}",
            backup_dir.display()
        ))
    })?;
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = format!("{prefix_label}.{epoch_ms}_{}_{seq}.bak", std::process::id());
    let backup_path = backup_dir.join(fname);
    atomic_write_0600(&backup_path, raw_bytes).map_err(|e| {
        LifecycleError::config(format!(
            "Failed to write 0600 host config backup '{}': {e}",
            backup_path.display()
        ))
    })?;
    Ok(backup_path)
}

#[derive(Debug, Clone, Default)]
pub struct ActivateShimParams<'a> {
    pub enable_shims: bool,
    pub bin_dir: Option<&'a Path>,
    pub policy: Option<&'a Path>,
    pub preset: Option<&'a str>,
    pub rule_ledger: Option<&'a Path>,
    pub pin_file: Option<&'a Path>,
    pub no_profile: bool,
    pub update_profile: bool,
    pub force: bool,
}

impl<'a> ActivateShimParams<'a> {
    pub fn is_requested(&self) -> bool {
        self.enable_shims
            || self.bin_dir.is_some()
            || self.policy.is_some()
            || self.preset.is_some()
            || self.rule_ledger.is_some()
            || self.pin_file.is_some()
            || self.update_profile
    }
}

pub fn execute_activate_with_shims(
    version: &str,
    host_raw: &str,
    explicit_home: Option<&Path>,
    explicit_bin_path: Option<&Path>,
    explicit_state_dir: Option<&Path>,
    shim_params: &ActivateShimParams<'_>,
    dry_run: bool,
) -> Result<ActivateReport, LifecycleError> {
    let host = HostSelection::parse(host_raw)?;
    let home = resolve_lifecycle_home(explicit_home)?;
    let state_dir = resolve_lifecycle_state_dir(&home, explicit_state_dir)?;
    let bin_path = resolve_active_vesper_bin_path(explicit_bin_path)?;

    let claude_path = home.join(".claude").join("settings.json");
    let cursor_path = home.join(".cursor").join("hooks.json");

    let claude_pre = if host.includes_claude() {
        let pre = preflight_host_config(&home, ".claude", "settings.json")?;
        let cmd = format_hook_command(&bin_path, "claude");
        let merged = merge_claude_activate(&pre.doc, &cmd, &pre.config_path)?;
        Some((pre, merged))
    } else {
        None
    };

    let cursor_pre = if host.includes_cursor() {
        let pre = preflight_host_config(&home, ".cursor", "hooks.json")?;
        let cmd = format_hook_command(&bin_path, "cursor");
        let merged = merge_cursor_activate(&pre.doc, &cmd, &pre.config_path)?;
        Some((pre, merged))
    } else {
        None
    };

    let backup_root = state_dir.join("backups").join("host_configs");
    ensure_no_symlink_components(&backup_root).map_err(|e| {
        LifecycleError::config(format!(
            "Refusing symlinked backup path '{}': {e}",
            backup_root.display()
        ))
    })?;

    let apply_one = |item: Option<(PreflightConfig, Map<String, Value>)>,
                     default_path: &Path,
                     backup_prefix: &str|
     -> Result<ActivateHostTargetReport, LifecycleError> {
        let Some((pre, merged)) = item else {
            return Ok(ActivateHostTargetReport {
                selected: false,
                config_path: default_path.display().to_string(),
                existed_before: false,
                changed: false,
                already_active: false,
                backup_path: None,
                mode_octal: "0600",
            });
        };
        let same_json = pre.existed_before && pre.doc == merged;
        let already_active = same_json && pre.had_0600_mode;
        let changed = !already_active;
        let mut backup_path = None;

        if changed && !dry_run {
            if pre.existed_before {
                let bak = write_timestamped_backup_0600(&state_dir, backup_prefix, &pre.raw_bytes)?;
                backup_path = Some(bak.display().to_string());
            }
            ensure_secure_dir(&pre.parent_dir).map_err(|e| {
                LifecycleError::config(format!(
                    "Failed to create host config dir '{}': {e}",
                    pre.parent_dir.display()
                ))
            })?;
            let mut rendered = serde_json::to_string_pretty(&Value::Object(merged))
                .unwrap_or_else(|_| "{}".to_string());
            rendered.push('\n');
            atomic_write_0600(&pre.config_path, rendered.as_bytes()).map_err(|e| {
                LifecycleError::config(format!(
                    "Failed to write host config '{}': {e}",
                    pre.config_path.display()
                ))
            })?;
        }

        Ok(ActivateHostTargetReport {
            selected: true,
            config_path: pre.config_path.display().to_string(),
            existed_before: pre.existed_before,
            changed,
            already_active,
            backup_path,
            mode_octal: "0600",
        })
    };

    let claude_rep = apply_one(claude_pre, &claude_path, "claude_settings.json")?;
    let cursor_rep = apply_one(cursor_pre, &cursor_path, "cursor_hooks.json")?;

    let shims_rep = if shim_params.is_requested() {
        let mut active_hook_paths = Vec::new();
        if claude_rep.selected {
            active_hook_paths.push(claude_path.clone());
        }
        if cursor_rep.selected {
            active_hook_paths.push(cursor_path.clone());
        }
        let s_opts = ShimInstallOptions {
            version,
            state_dir: &state_dir,
            home: &home,
            vesper_bin: &bin_path,
            explicit_bin_dir: shim_params.bin_dir,
            policy_path: shim_params.policy,
            rule_ledger_path: shim_params.rule_ledger,
            explicit_pin_file: shim_params.pin_file,
            preset: shim_params.preset.unwrap_or("recommended"),
            no_profile: shim_params.no_profile,
            update_profile: shim_params.update_profile,
            force: shim_params.force,
            dry_run,
            host_hook_paths: &active_hook_paths,
        };
        Some(execute_shims_install(&s_opts).map_err(LifecycleError::config)?)
    } else {
        None
    };

    Ok(ActivateReport {
        ok: true,
        schema_version: "1.0",
        version: version.to_string(),
        action: "activate",
        dry_run,
        host: host.as_str(),
        home: home.display().to_string(),
        bin_path: bin_path.display().to_string(),
        state_dir: state_dir.display().to_string(),
        targets: ActivateTargets {
            claude: claude_rep,
            cursor: cursor_rep,
        },
        shims: shims_rep,
    })
}

pub fn execute_deactivate(
    version: &str,
    host_raw: &str,
    explicit_home: Option<&Path>,
    explicit_state_dir: Option<&Path>,
    dry_run: bool,
) -> Result<DeactivateReport, LifecycleError> {
    execute_deactivate_with_shims(
        version,
        host_raw,
        explicit_home,
        explicit_state_dir,
        false,
        None,
        None,
        dry_run,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_deactivate_with_shims(
    version: &str,
    host_raw: &str,
    explicit_home: Option<&Path>,
    explicit_state_dir: Option<&Path>,
    clean_shims: bool,
    explicit_bin_dir: Option<&Path>,
    explicit_pin_file: Option<&Path>,
    dry_run: bool,
) -> Result<DeactivateReport, LifecycleError> {
    let host = HostSelection::parse(host_raw)?;
    let home = resolve_lifecycle_home(explicit_home)?;
    let state_dir = resolve_lifecycle_state_dir(&home, explicit_state_dir)?;

    let claude_path = home.join(".claude").join("settings.json");
    let cursor_path = home.join(".cursor").join("hooks.json");

    let claude_pre = if host.includes_claude() {
        let pre = preflight_host_config(&home, ".claude", "settings.json")?;
        let (stripped, removed) = if pre.existed_before {
            strip_claude_deactivate(&pre.doc, &pre.config_path)?
        } else {
            (Map::new(), false)
        };
        Some((pre, stripped, removed))
    } else {
        None
    };

    let cursor_pre = if host.includes_cursor() {
        let pre = preflight_host_config(&home, ".cursor", "hooks.json")?;
        let (stripped, removed) = if pre.existed_before {
            strip_cursor_deactivate(&pre.doc, &pre.config_path)?
        } else {
            (Map::new(), false)
        };
        Some((pre, stripped, removed))
    } else {
        None
    };

    let apply_one = |item: Option<(PreflightConfig, Map<String, Value>, bool)>,
                     default_path: &Path|
     -> Result<DeactivateHostTargetReport, LifecycleError> {
        let Some((pre, stripped, removed)) = item else {
            return Ok(DeactivateHostTargetReport {
                selected: false,
                config_path: default_path.display().to_string(),
                existed_before: false,
                changed: false,
                already_inactive: true,
                mode_octal: "0600",
            });
        };
        if !pre.existed_before || !removed {
            return Ok(DeactivateHostTargetReport {
                selected: true,
                config_path: pre.config_path.display().to_string(),
                existed_before: pre.existed_before,
                changed: false,
                already_inactive: true,
                mode_octal: "0600",
            });
        }
        if !dry_run {
            let mut rendered = serde_json::to_string_pretty(&Value::Object(stripped))
                .unwrap_or_else(|_| "{}".to_string());
            rendered.push('\n');
            atomic_write_0600(&pre.config_path, rendered.as_bytes()).map_err(|e| {
                LifecycleError::config(format!(
                    "Failed to write host config '{}': {e}",
                    pre.config_path.display()
                ))
            })?;
        }
        Ok(DeactivateHostTargetReport {
            selected: true,
            config_path: pre.config_path.display().to_string(),
            existed_before: true,
            changed: true,
            already_inactive: false,
            mode_octal: "0600",
        })
    };

    let claude_rep = apply_one(claude_pre, &claude_path)?;
    let cursor_rep = apply_one(cursor_pre, &cursor_path)?;

    let shims_rep = if clean_shims || explicit_bin_dir.is_some() || explicit_pin_file.is_some() {
        let target_bin = if let Some(bd) = explicit_bin_dir {
            bd.to_path_buf()
        } else {
            let state_pin = state_dir.join("defense_pin.json");
            read_bytes_nofollow(&state_pin)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| v.get("bin_dir").and_then(Value::as_str).map(PathBuf::from))
                .unwrap_or_else(|| state_dir.join("shims"))
        };
        Some(
            remove_vesper_shims_in_dir(
                &target_bin,
                Some(&state_dir),
                explicit_pin_file,
                Some(&home),
                dry_run,
            )
            .map_err(LifecycleError::config)?,
        )
    } else {
        None
    };

    let shims_did_work = shims_rep
        .as_ref()
        .is_some_and(|s| !s.removed_shims.is_empty() || !s.removed_pin_files.is_empty());
    let already_inactive = (!claude_rep.selected || claude_rep.already_inactive)
        && (!cursor_rep.selected || cursor_rep.already_inactive)
        && !shims_did_work;

    Ok(DeactivateReport {
        ok: true,
        schema_version: "1.0",
        version: version.to_string(),
        action: "deactivate",
        dry_run,
        host: host.as_str(),
        home: home.display().to_string(),
        state_dir: state_dir.display().to_string(),
        already_inactive,
        targets: DeactivateTargets {
            claude: claude_rep,
            cursor: cursor_rep,
        },
        shims: shims_rep,
    })
}

fn remove_tree_nofollow(root: &Path) -> Result<(), LifecycleError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(LifecycleError::config(format!(
                "Failed to inspect '{}': {err}",
                root.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        fs::remove_file(root).map_err(|e| {
            LifecycleError::config(format!("Failed to unlink '{}': {e}", root.display()))
        })?;
        return Ok(());
    }
    let entries = fs::read_dir(root).map_err(|e| {
        LifecycleError::config(format!(
            "Failed to read directory '{}': {e}",
            root.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            LifecycleError::config(format!(
                "Failed reading directory entry in '{}': {e}",
                root.display()
            ))
        })?;
        let child = entry.path();
        let cmeta = fs::symlink_metadata(&child).map_err(|e| {
            LifecycleError::config(format!("Failed to inspect '{}': {e}", child.display()))
        })?;
        if cmeta.file_type().is_symlink() || !cmeta.is_dir() {
            fs::remove_file(&child).map_err(|e| {
                LifecycleError::config(format!("Failed to remove '{}': {e}", child.display()))
            })?;
        } else {
            remove_tree_nofollow(&child)?;
        }
    }
    fs::remove_dir(root).map_err(|e| {
        LifecycleError::config(format!(
            "Failed to remove directory '{}': {e}",
            root.display()
        ))
    })?;
    Ok(())
}

pub fn execute_uninstall(
    version: &str,
    explicit_home: Option<&Path>,
    explicit_bin_dir: Option<&Path>,
    explicit_state_dir: Option<&Path>,
    purge_data: bool,
    dry_run: bool,
) -> Result<UninstallReport, LifecycleError> {
    let home = resolve_lifecycle_home(explicit_home)?;
    let state_dir = resolve_lifecycle_state_dir(&home, explicit_state_dir)?;

    let raw_bin_dir = match explicit_bin_dir {
        Some(bd) => bd.to_path_buf(),
        None => home.join(".local").join("bin"),
    };
    let bin_dir = normalize_preserving_symlinks(&raw_bin_dir);
    if bin_dir == Path::new("/") || bin_dir == home {
        return Err(LifecycleError::config(format!(
            "Refusing unsafe --bin-dir target: {}",
            bin_dir.display()
        )));
    }
    validate_directory_path(&bin_dir, "--bin-dir")?;

    if purge_data && (home.starts_with(&state_dir) || bin_dir.starts_with(&state_dir)) {
        return Err(LifecycleError::config(format!(
            "Refusing unsafe --purge-data state directory: {}",
            state_dir.display()
        )));
    }

    let dot_local = home.join(".local");
    let dot_share = dot_local.join("share");
    for anc in [&dot_local, &dot_share] {
        if fs::symlink_metadata(anc).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(LifecycleError::config(format!(
                "Refusing symlinked share ancestor: {}",
                anc.display()
            )));
        }
    }

    // Step 1: Deactivate all host hooks first so editors never break with missing `vesper`.
    let deact = execute_deactivate(
        version,
        "all",
        Some(&home),
        Some(&state_dir),
        dry_run,
    )?;

    // Step 2: Remove VesperOS binaries + VesperOS-managed shims inside `<bin-dir>` and `<home>/.local/share/vesper-os`.
    let mut removed_paths = Vec::new();
    for bname in ["vesper", "vesper-rust"] {
        let bp = bin_dir.join(bname);
        if let Ok(meta) = fs::symlink_metadata(&bp) {
            if meta.file_type().is_symlink() || meta.is_file() {
                if !dry_run {
                    fs::remove_file(&bp).map_err(|e| {
                        LifecycleError::config(format!(
                            "Failed to remove binary '{}': {e}",
                            bp.display()
                        ))
                    })?;
                }
                removed_paths.push(bp.display().to_string());
            }
        }
    }

    if bin_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&bin_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let is_pin = p.file_name().and_then(|s| s.to_str()) == Some(BIN_DIR_PIN_FILENAME);
                if is_pin || is_vesper_managed_shim(&p) {
                    let s = p.display().to_string();
                    if !removed_paths.contains(&s) {
                        if !dry_run {
                            let _ = clear_os_immutable_flag(&p);
                            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
                            fs::remove_file(&p).map_err(|e| {
                                LifecycleError::config(format!(
                                    "Failed to remove Vesper shim '{}': {e}",
                                    p.display()
                                ))
                            })?;
                        }
                        removed_paths.push(s);
                    }
                }
            }
        }
    }
    let _ = remove_profile_marker_blocks(&home, dry_run);

    let share_vesper = dot_share.join("vesper-os");
    if let Ok(smeta) = fs::symlink_metadata(&share_vesper) {
        if !dry_run {
            if smeta.file_type().is_symlink() || !smeta.is_dir() {
                fs::remove_file(&share_vesper).map_err(|e| {
                    LifecycleError::config(format!(
                        "Failed to remove '{}': {e}",
                        share_vesper.display()
                    ))
                })?;
            } else {
                remove_tree_nofollow(&share_vesper)?;
            }
        }
        removed_paths.push(share_vesper.display().to_string());
    }

    // Step 3: Preserve `<state_dir>` user data by default; purge ONLY on explicit `--purge-data`.
    let state_existed = fs::symlink_metadata(&state_dir).is_ok();
    let (state_data_preserved, state_data_purged) = if purge_data {
        if state_existed && !dry_run {
            remove_tree_nofollow(&state_dir)?;
        }
        if state_existed {
            removed_paths.push(state_dir.display().to_string());
        }
        (false, state_existed)
    } else {
        (true, false)
    };

    Ok(UninstallReport {
        ok: true,
        schema_version: "1.0",
        version: version.to_string(),
        action: "uninstall",
        dry_run,
        purge_data,
        home: home.display().to_string(),
        bin_dir: bin_dir.display().to_string(),
        state_dir: state_dir.display().to_string(),
        deactivated: deact.targets,
        removed_paths,
        state_data_preserved,
        state_data_purged,
    })
}

fn emit_lifecycle_err(err: LifecycleError, as_json: bool) -> ExitCode {
    if as_json {
        println!(
            "{}",
            json!({
                "ok": false,
                "error": err.message,
                "error_type": err.error_type,
            })
        );
    } else {
        eprintln!("error: {}", err.message);
    }
    ExitCode::from(err.exit_code)
}

#[allow(clippy::too_many_arguments)]
pub fn run_activate_command(
    version: &str,
    host: &str,
    home: Option<&Path>,
    bin_path: Option<&Path>,
    explicit_state_dir: Option<&Path>,
    shim_params: &ActivateShimParams<'_>,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
    match execute_activate_with_shims(
        version,
        host,
        home,
        bin_path,
        explicit_state_dir,
        shim_params,
        dry_run,
    ) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                let mode_tag = if rep.dry_run { "DRY-RUN" } else { "ACTIVE" };
                println!("VesperOS Host Hooks: {mode_tag} (host={})", rep.host);
                println!("  bin_path  : {}", rep.bin_path);
                if rep.targets.claude.selected {
                    println!(
                        "  claude    : {} ({})",
                        rep.targets.claude.config_path,
                        if rep.targets.claude.already_active {
                            "already active"
                        } else {
                            "merged 0600"
                        }
                    );
                }
                if rep.targets.cursor.selected {
                    println!(
                        "  cursor    : {} ({})",
                        rep.targets.cursor.config_path,
                        if rep.targets.cursor.already_active {
                            "already active"
                        } else {
                            "merged 0600"
                        }
                    );
                }
                if let Some(ref srep) = rep.shims {
                    println!(
                        "  shims     : {} ({} command(s), preset={})",
                        srep.bin_dir, srep.installed_count, srep.preset
                    );
                    println!("  pin_file  : {}", srep.pin_file);
                    println!("  path_hint : {}", srep.export_path_hint);
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => emit_lifecycle_err(err, as_json),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_deactivate_command(
    version: &str,
    host: &str,
    home: Option<&Path>,
    explicit_state_dir: Option<&Path>,
    clean_shims: bool,
    bin_dir: Option<&Path>,
    pin_file: Option<&Path>,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
    match execute_deactivate_with_shims(
        version,
        host,
        home,
        explicit_state_dir,
        clean_shims,
        bin_dir,
        pin_file,
        dry_run,
    ) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                let mode_tag = if rep.dry_run { "DRY-RUN" } else { "INACTIVE" };
                println!("VesperOS Host Hooks: {mode_tag} (host={})", rep.host);
                if rep.targets.claude.selected {
                    println!(
                        "  claude    : {} ({})",
                        rep.targets.claude.config_path,
                        if rep.targets.claude.already_inactive {
                            "already clean"
                        } else {
                            "hooks removed"
                        }
                    );
                }
                if rep.targets.cursor.selected {
                    println!(
                        "  cursor    : {} ({})",
                        rep.targets.cursor.config_path,
                        if rep.targets.cursor.already_inactive {
                            "already clean"
                        } else {
                            "hooks removed"
                        }
                    );
                }
                if let Some(ref srep) = rep.shims {
                    println!(
                        "  shims     : removed {} shim(s) from {}",
                        srep.removed_shims.len(),
                        srep.bin_dir
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => emit_lifecycle_err(err, as_json),
    }
}

pub fn run_uninstall_command(
    version: &str,
    home: Option<&Path>,
    bin_dir: Option<&Path>,
    explicit_state_dir: Option<&Path>,
    purge_data: bool,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
    match execute_uninstall(version, home, bin_dir, explicit_state_dir, purge_data, dry_run) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                let mode_tag = if rep.dry_run {
                    "DRY-RUN"
                } else {
                    "UNINSTALLED"
                };
                println!("VesperOS Uninstall: {mode_tag}");
                println!("  removed   : {} item(s)", rep.removed_paths.len());
                println!(
                    "  state_dir : {} ({})",
                    rep.state_dir,
                    if rep.state_data_preserved {
                        "preserved; pass --purge-data to remove"
                    } else {
                        "purged"
                    }
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => emit_lifecycle_err(err, as_json),
    }
}
