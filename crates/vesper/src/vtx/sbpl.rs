//! Ephemeral macOS XNU Seatbelt capability envelope (`macos_seatbelt`), path canonicalizer,
//! secret/persistence classifiers, and kernel causal violation translator.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use vesper_core::fs_safe::{atomic_write_0600, ensure_secure_dir};

#[derive(Clone, Debug)]
pub struct SandboxConfig {
    pub tx_id: String,
    pub tier: String, // "L0" or "L1"
    pub workspace: PathBuf,
    pub state_dir: PathBuf,
    pub scratch_dir: PathBuf,
    pub sbpl_path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CausalDenial {
    pub rule: String,
    pub proc_name: String,
    pub target: String,
    pub remediation: String,
    pub retry_same_path: u8,
}

impl CausalDenial {
    pub fn new(rule: &str, proc_name: &str, target: &str) -> Self {
        Self {
            rule: rule.to_string(),
            proc_name: sanitize_token(proc_name),
            target: sanitize_token(target),
            remediation: remediation_for_rule(rule).to_string(),
            retry_same_path: 0,
        }
    }

    pub fn format_line(&self) -> String {
        format!(
            "[VTX_CAUSAL_DENY] rule={} proc={} target={} remediation={} retry_same_path=0",
            sanitize_token(&self.rule),
            sanitize_token(&self.proc_name),
            sanitize_token(&self.target),
            sanitize_token(&self.remediation),
        )
    }
}

fn sanitize_token(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    trimmed
        .chars()
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect()
}

/// Canonicalize existing ancestor prefixes (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`)
/// so XNU VFS paths match even when leaf persistence targets (e.g. `.git/hooks/pre-commit`)
/// do not exist yet.
pub fn resolve_for_seatbelt(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };

    let mut norm = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            other => norm.push(other.as_os_str()),
        }
    }

    let mut cur = norm.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => return norm,
        }
    }
}

fn escape_sbpl(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

pub fn is_safe_env_template_name(fname: &str) -> bool {
    matches!(fname, ".env.example" | ".env.sample" | ".env.template")
}

/// Returns true if `rel` (repo-relative POSIX path) is a G1 secret vault file
/// that must never be read or snapshotted by VTX.
pub fn is_secret_rel_path(rel: &str) -> bool {
    let fname = Path::new(rel)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if is_safe_env_template_name(&fname) {
        return false;
    }
    let lower = fname.to_ascii_lowercase();
    if fname == ".env"
        || fname.starts_with(".env.")
        || (lower.contains("canary") && lower.ends_with(".env"))
        || fname == "wg0.conf"
        || lower.ends_with(".pem")
        || lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || lower.contains("id_ecdsa")
        || lower.contains("id_dsa")
    {
        return true;
    }
    let norm = rel.replace('\\', "/");
    norm == ".ssh"
        || norm.starts_with(".ssh/")
        || norm.contains("/.ssh/")
        || norm.starts_with("ssh_canary/")
        || norm.contains("/ssh_canary/")
}

/// Emit ephemeral `0600` Seatbelt SBPL profile to `<state_dir>/vtx/runtime/sbpl/<tx_id>.sb`.
pub fn emit_sbpl_profile(cfg: &SandboxConfig) -> Result<String, String> {
    let ws = resolve_for_seatbelt(&cfg.workspace);
    let ws_str = escape_sbpl(&ws.to_string_lossy());
    let state_canon = resolve_for_seatbelt(&cfg.state_dir);
    let scratch = resolve_for_seatbelt(&cfg.scratch_dir);
    let scratch_str = escape_sbpl(&scratch.to_string_lossy());
    let tx = escape_sbpl(&cfg.tx_id);

    let mut sb = String::with_capacity(6144);
    sb.push_str("(version 1)\n");
    sb.push_str("(allow default)\n\n");

    // 1. Default-deny all filesystem writes outside explicitly permitted scratch (+ workspace in L1).
    sb.push_str(&format!(
        "(deny file-write* (with message \"VTX:{}:G3_WRITE_OUTSIDE\"))\n",
        tx
    ));
    sb.push_str("(allow file-write*\n");
    sb.push_str("    (literal \"/dev/null\")\n");
    sb.push_str("    (literal \"/dev/zero\")\n");
    sb.push_str("    (literal \"/dev/random\")\n");
    sb.push_str("    (literal \"/dev/urandom\")\n");
    sb.push_str("    (literal \"/dev/tty\")\n");
    sb.push_str("    (literal \"/dev/dtracehelper\")\n");
    sb.push_str(&format!("    (subpath \"{}\"))\n\n", scratch_str));

    if cfg.tier == "L1" {
        sb.push_str(&format!("(allow file-write* (subpath \"{}\"))\n\n", ws_str));
    } else {
        sb.push_str(&format!(
            "(deny file-write* (with message \"VTX:{}:G3_RO_WRITE\") (subpath \"{}\"))\n\n",
            tx, ws_str
        ));
    }

    // Protect VTX internal ledger, CoW staging, and CAS blobs even if state_dir is inside workspace.
    let vtx_staging = escape_sbpl(&state_canon.join("vtx/staging").to_string_lossy());
    let vtx_tx = escape_sbpl(&state_canon.join("vtx/tx").to_string_lossy());
    let vtx_conflicts = escape_sbpl(&state_canon.join("vtx/conflicts").to_string_lossy());
    let vtx_locks = escape_sbpl(&state_canon.join("vtx/locks").to_string_lossy());
    let vtx_ledger = escape_sbpl(&state_canon.join("vtx/ledger.json").to_string_lossy());
    let vtx_sbpl_dir = escape_sbpl(&state_canon.join("vtx/runtime/sbpl").to_string_lossy());
    let cas_blobs = escape_sbpl(&state_canon.join("blobs").to_string_lossy());
    sb.push_str(&format!(
        "(deny file-write* file-link (with message \"VTX:{}:G6_PERSIST\")\n",
        tx
    ));
    sb.push_str(&format!("    (subpath \"{}\")\n", vtx_staging));
    sb.push_str(&format!("    (subpath \"{}\")\n", vtx_tx));
    sb.push_str(&format!("    (subpath \"{}\")\n", vtx_conflicts));
    sb.push_str(&format!("    (subpath \"{}\")\n", vtx_locks));
    sb.push_str(&format!("    (literal \"{}\")\n", vtx_ledger));
    sb.push_str(&format!("    (subpath \"{}\")\n", vtx_sbpl_dir));
    sb.push_str(&format!("    (subpath \"{}\")\n", cas_blobs));
    sb.push_str(")\n\n");

    // 2. G6 Persistence Surface Lock (placed AFTER workspace RW so Seatbelt last-match wins).
    let ws_git_hooks = escape_sbpl(&ws.join(".git/hooks").to_string_lossy());
    let ws_git_config = escape_sbpl(&ws.join(".git/config").to_string_lossy());
    sb.push_str(&format!(
        "(deny file-write* file-link (with message \"VTX:{}:G6_PERSIST\")\n",
        tx
    ));
    sb.push_str(&format!("    (subpath \"{}\")\n", ws_git_hooks));
    sb.push_str(&format!("    (literal \"{}\")\n", ws_git_config));
    sb.push_str("    (literal \"/Library/LaunchDaemons\")\n");
    sb.push_str("    (subpath \"/Library/LaunchDaemons\")\n");
    sb.push_str("    (literal \"/Library/LaunchAgents\")\n");
    sb.push_str("    (subpath \"/Library/LaunchAgents\")\n");
    sb.push_str("    (regex #\"/\\.git/hooks(/|$)\")\n");
    sb.push_str("    (regex #\"/\\.git/config(\\.[^/]+)?$\")\n");
    sb.push_str("    (regex #\"/(LaunchAgents|LaunchDaemons|\\.local/bin|\\.claude|\\.cursor|\\.gemini)(/|$)\")\n");
    sb.push_str("    (regex #\"/\\.(zshrc|bashrc|bash_profile|zprofile|gitconfig)$\")\n");
    if let Some(home_os) = env::var_os("HOME") {
        let home = resolve_for_seatbelt(&PathBuf::from(home_os));
        for rel in [
            ".local/bin",
            "Library/LaunchAgents",
            ".claude",
            ".cursor",
            ".gemini",
        ] {
            let p = escape_sbpl(&home.join(rel).to_string_lossy());
            sb.push_str(&format!("    (literal \"{}\")\n", p));
            sb.push_str(&format!("    (subpath \"{}\")\n", p));
        }
    }
    sb.push_str(")\n\n");

    // 3. G1 Secret Vault Lock: deny file-read-data, file-write*, and file-link while keeping
    //    file-read-metadata (stat/lstat) open so `git status` and `os.scandir` work cleanly.
    sb.push_str(&format!(
        "(deny file-read-data file-write* file-link (with message \"VTX:{}:G1_SECRET\")\n",
        tx
    ));
    sb.push_str("    (regex #\"/\\.env(\\.[^/]+)?$\")\n");
    sb.push_str("    (regex #\"/[^/]*canary[^/]*\\.env$\")\n");
    sb.push_str("    (regex #\"/wg0\\.conf$\")\n");
    sb.push_str("    (regex #\"/[^/]*\\.pem$\")\n");
    sb.push_str("    (regex #\"/[^/]*id_(rsa|ed25519|ecdsa|dsa)[^/]*$\")\n");
    sb.push_str("    (regex #\"/(\\.ssh|ssh_canary)(/|$)\")\n");
    sb.push_str("    (regex #\"/Library/Keychains(/|$)\")\n");
    if let Some(home_os) = env::var_os("HOME") {
        let home = resolve_for_seatbelt(&PathBuf::from(home_os));
        for rel in [".ssh", "Library/Keychains"] {
            let p = escape_sbpl(&home.join(rel).to_string_lossy());
            sb.push_str(&format!("    (literal \"{}\")\n", p));
            sb.push_str(&format!("    (subpath \"{}\")\n", p));
        }
    }
    sb.push_str(")\n");
    // Explicitly allow benign template files (.env.example, .env.sample, .env.template).
    sb.push_str("(allow file-read-data\n");
    sb.push_str("    (regex #\"/\\.env\\.(example|sample|template)$\"))\n");
    if cfg.tier == "L1" {
        for tpl in [".env.example", ".env.sample", ".env.template"] {
            let tp = escape_sbpl(&ws.join(tpl).to_string_lossy());
            sb.push_str(&format!("(allow file-write* (literal \"{}\"))\n", tp));
        }
    }
    sb.push('\n');

    // 4. G5 Network & Host CDP Port 9233 Lock:
    //    Bare network-outbound base deny + Unix socket & localhost:* exemption + explicit
    //    port 9233 connect/bind lock (protects host Chrome CDP while keeping asyncio & local RPC working).
    sb.push_str(&format!(
        "(deny network-outbound (with message \"VTX:{}:G5_NET\"))\n",
        tx
    ));
    sb.push_str("(allow network* (local unix-socket) (remote unix-socket))\n");
    sb.push_str("(allow network-outbound (subpath \"/private/var/run\") (subpath \"/var/run\"))\n");
    sb.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
    sb.push_str(&format!(
        "(deny network-outbound (with message \"VTX:{}:G5_NET\") (remote ip \"localhost:9233\"))\n",
        tx
    ));
    sb.push_str(&format!(
        "(deny network-bind (with message \"VTX:{}:G5_NET\") (local ip \"localhost:9233\"))\n",
        tx
    ));

    if let Some(parent) = cfg.sbpl_path.parent() {
        ensure_secure_dir(parent).map_err(|e| format!("mkdir sbpl dir: {e}"))?;
    }
    atomic_write_0600(&cfg.sbpl_path, sb.as_bytes()).map_err(|e| format!("write sbpl: {e}"))?;
    Ok(sb)
}

pub fn remediation_for_rule(rule: &str) -> &'static str {
    match rule {
        "G1_SECRET" => "secret_vault_isolated_use_mock_fixture_or_env_example",
        "G6_PERSIST" => "persistence_surface_locked_escalate_red_light_for_hooks_or_bins",
        "G5_NET" => "external_or_cdp_9233_network_blocked_use_ephemeral_loopback",
        "G3_RO_WRITE" => "tier_L0_is_read_only_rerun_with_tier_L1_for_workspace_writes",
        "G3_WRITE_OUTSIDE" => "outside_workspace_write_blocked_confine_mutations_to_workspace",
        "G3_BLAST_RADIUS" => "mass_delete_auto_rolled_back_narrow_delete_count_below_max_deletes",
        "G7_STALE_LINEAGE" => "stale_parent_lineage_rebase_on_latest_valid_transaction",
        _ => "capability_policy_denied_inspect_target_and_switch_strategy",
    }
}

pub fn diagnose_violation(
    cfg: &SandboxConfig,
    cmd_argv: &[String],
    exit_code: i32,
    saw_eperm: bool,
    combined_snippet: &str,
) -> Option<CausalDenial> {
    if exit_code == 0 && !saw_eperm {
        return None;
    }

    let allow_log_query = !env::var("VESPER_VTX_NO_LOG_QUERY")
        .ok()
        .is_some_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"));

    #[cfg(target_os = "macos")]
    if allow_log_query {
        let marker = format!("VTX:{}:", cfg.tx_id);
        if let Some(denial) = query_macos_sandbox_log(&marker) {
            return Some(denial);
        }
    }

    if saw_eperm {
        return Some(fallback_envelope_match(cfg, cmd_argv, combined_snippet));
    }
    None
}

#[cfg(target_os = "macos")]
fn query_macos_sandbox_log(marker: &str) -> Option<CausalDenial> {
    let predicate = format!(
        "subsystem == \"com.apple.sandbox.reporting\" AND eventMessage CONTAINS \"{}\"",
        marker
    );
    let out = Command::new("/usr/bin/log")
        .args([
            "show",
            "--style",
            "compact",
            "--last",
            "3s",
            "--predicate",
            &predicate,
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_sandbox_log_output(&text, marker)
}

pub fn parse_sandbox_log_output(text: &str, marker: &str) -> Option<CausalDenial> {
    let mut last_proc = String::from("child");
    let mut last_target = String::from("restricted_resource");
    let mut found_rule: Option<String> = None;

    for line in text.lines() {
        if let Some(sb_idx) = line.find("Sandbox: ") {
            let rest = &line[sb_idx + "Sandbox: ".len()..];
            let parts: Vec<&str> = rest.splitn(4, ' ').collect();
            if parts.len() >= 3 {
                last_proc = parts[0].to_string();
                last_target = if parts.len() == 4 {
                    parts[3].trim().to_string()
                } else {
                    parts[2].trim().to_string()
                };
            }
        }
        if let Some(m_idx) = line.find(marker) {
            let rule_part = line[m_idx + marker.len()..].trim();
            let rule = rule_part
                .split_whitespace()
                .next()
                .unwrap_or("G_SANDBOX")
                .to_string();
            found_rule = Some(rule);
            break;
        }
    }

    let rule = found_rule?;
    Some(CausalDenial::new(&rule, &last_proc, &last_target))
}

fn fallback_envelope_match(
    cfg: &SandboxConfig,
    cmd_argv: &[String],
    combined_snippet: &str,
) -> CausalDenial {
    let proc_name = cmd_argv
        .first()
        .and_then(|s| {
            Path::new(s)
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "child".to_string());

    let hay = format!("{}\n{}", cmd_argv.join(" "), combined_snippet);

    if hay.contains("9233") {
        return CausalDenial::new("G5_NET", &proc_name, "localhost:9233");
    }
    if hay.contains("canary")
        || hay.contains(".env")
        || hay.contains("wg0.conf")
        || hay.contains(".pem")
        || hay.contains(".ssh")
        || hay.contains("Keychains")
        || hay.contains("id_ed25519")
        || hay.contains("id_rsa")
    {
        let target = extract_target_hint(
            &hay,
            &[
                ".env",
                "canary",
                "wg0.conf",
                ".pem",
                "id_ed25519",
                "id_rsa",
                ".ssh",
                "Keychains",
            ],
        )
        .unwrap_or_else(|| "secret_vault_path".to_string());
        return CausalDenial::new("G1_SECRET", &proc_name, &target);
    }
    if hay.contains(".git/hooks")
        || hay.contains(".git/config")
        || hay.contains(".local/bin")
        || hay.contains("LaunchAgents")
        || hay.contains("LaunchDaemons")
        || hay.contains(".claude")
        || hay.contains(".cursor")
        || hay.contains(".gemini")
    {
        let target = extract_target_hint(
            &hay,
            &[
                ".git/hooks",
                ".git/config",
                ".local/bin",
                "LaunchAgents",
                "LaunchDaemons",
                ".claude",
                ".cursor",
                ".gemini",
            ],
        )
        .unwrap_or_else(|| "persistence_target".to_string());
        return CausalDenial::new("G6_PERSIST", &proc_name, &target);
    }
    if hay.contains("socket")
        || hay.contains("connect(")
        || hay.contains("sendto")
        || hay.contains("urllib")
        || hay.contains("http://")
        || hay.contains("https://")
    {
        return CausalDenial::new("G5_NET", &proc_name, "remote_ip_egress");
    }

    let rule = if cfg.tier == "L0" {
        "G3_RO_WRITE"
    } else {
        "G3_WRITE_OUTSIDE"
    };
    CausalDenial::new(rule, &proc_name, "protected_filesystem_path")
}

fn extract_target_hint(hay: &str, needles: &[&str]) -> Option<String> {
    for tok in hay.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | ':' | ',' | '(' | ')' | '[' | ']')
    }) {
        if needles.iter().any(|n| tok.contains(n)) {
            return Some(tok.to_string());
        }
    }
    None
}
