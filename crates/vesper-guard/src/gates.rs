//! Deterministic G1-G8 outbound policy evaluator & Stop manual-shirk guard for `vesper-guard`.
//! Zero regex compilation on benign/G1-G6 hot paths; 100% pure ASCII source (`byte < 128`).

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use vesper_core::cas::sha256_hex;
use vesper_core::fs_safe::read_bytes_nofollow;
use vesper_core::policy::evaluate_ratchet_cell;

use crate::shell_ast::{analyze_shell_command, EvalCtx};
use crate::unicode_norm::{fold_for_secret_and_path, nfkc_collapse_ws};
use crate::{HookEventKind, HookRequest, HookVerdict, HostProtocol};

const ALLOWED_ENV_TEMPLATES: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.test.example",
];

const PROTECTED_BASENAMES: &[&str] = &[
    "agents.md",
    "gemini.md",
    "claude.md",
    "soul.md",
    "hooks.json",
    "redlines.json",
    "constitution_source.json",
];

const PROTECTED_DIR_SEGMENTS: &[&str] = &["00_constitution", "03_guards", ".gemini"];

const CRITICAL_EXACT_ROOTS: &[&str] = &[
    "/",
    "/etc",
    "/System",
    "/bin",
    "/sbin",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/private/etc",
];

const CRITICAL_ROOT_PREFIXES: &[&str] = &[
    "/etc/",
    "/System/",
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/private/etc/",
];

const BANNED_SUBAGENT_MODELS: &[&str] = &["claude-3-opus", "opus-max", "gpt-4-32k", "astra"];
const BANNED_CODEX_MODELS: &[&str] = &["astra", "gpt-4-32k", "o1-pro-expensive", "opus-max"];

const CUSTOM_POLICY_ALLOWED_KEYS: &[&str] = &[
    "schema_version",
    "protected_paths",
    "protected_basenames",
    "protected_dir_segments",
    "protected_globs",
    "guarded_script_patterns",
    "prompt_budgets",
    "prompt_closure_budget",
    "prompt_closure_files",
    "closure_scan_roots",
    "allow_flat_rewrite",
    "rule_ledger_path",
    "prompt_bounce_limit",
    "prompt_bounce_state_path",
    "scratch_roots",
    "fold_heavy_commands",
];

#[derive(Debug, Clone, Default)]
pub struct CustomPolicy {
    pub self_paths: HashSet<String>,
    pub exact_paths: HashSet<String>,
    pub basenames: HashSet<String>,
    pub dir_segments: HashSet<String>,
    pub globs: Vec<String>,
    pub guarded_scripts: Vec<String>,
    pub scratch_roots: Vec<String>,
    pub prompt_budgets: BTreeMap<String, usize>,
    pub allow_flat_rewrite: bool,
    pub rule_ledger_path: Option<String>,
    pub prompt_bounce_limit: Option<usize>,
    pub prompt_bounce_state_path: Option<String>,
    pub fold_heavy_commands: bool,
}

// ============================================================================
// Top-level Request Dispatcher
// ============================================================================

pub fn evaluate_request(req: &HookRequest) -> HookVerdict {
    match req.event {
        HookEventKind::Stop => evaluate_stop_hook(req),
        HookEventKind::PreInvocation => HookVerdict::Allow,
        HookEventKind::PreToolUse => evaluate_pre_tool_use(req),
    }
}

fn resolve_modes(req: &HookRequest) -> (&'static str, &'static str) {
    if req.unattended == Some(true) {
        return ("unattended", "unattended");
    }
    let env_rm = env::var("VESPER_RUN_MODE").ok();
    let rm = req
        .run_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| env_rm.as_deref().map(str::trim).filter(|s| !s.is_empty()));

    match rm {
        Some(m) if m.eq_ignore_ascii_case("interactive") => ("interactive", "interactive"),
        Some(_) => ("unattended", "unattended"),
        None => ("interactive", "unattended"),
    }
}

fn evaluate_pre_tool_use(req: &HookRequest) -> HookVerdict {
    let Some(raw_tool) = req.tool_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return HookVerdict::Deny {
            reason: "[FAIL_CLOSED] PreToolUse payload missing valid tool name.".to_string(),
        };
    };
    let tool_canon = canonicalize_tool_name(req.host, raw_tool);
    let (eff_mode, eff_g3_mode) = resolve_modes(req);
    let cwd = req.cwd.as_deref();

    let is_shell = is_shell_tool(&tool_canon) || req.command.is_some();
    let is_read = is_read_tool(&tool_canon) && !is_shell;
    let is_write = is_write_tool(&tool_canon);
    let is_delete = tool_canon == "delete_file";

    // Fast path for pure read tools: G1 secret check only -> Allow.
    if is_read {
        for p in &req.path_values {
            if is_secret_path_in_cwd(p, cwd) {
                return HookVerdict::Deny {
                    reason: "[G1:SECRET_ACCESS_BLOCKED] Direct access to sensitive credential or secret file is forbidden.".to_string(),
                };
            }
        }
        return HookVerdict::Allow;
    }

    // Ultra-fast zero-alloc path for pure ASCII read-only shell commands (e.g. `git status --short`, `ls -la`, `pwd`)
    // when no G8 rule_ledger hint is active and command does not trigger G5 `git log`/`git diff` spill.
    if is_shell {
        if let Some(cmd_text) = req.command.as_deref() {
            if is_pure_readonly_shell_fast(cmd_text) && !has_g8_ledger_hint(req, cwd) {
                for tok in cmd_text.split_whitespace().skip(1) {
                    if is_secret_path_in_cwd(tok, cwd) {
                        return HookVerdict::Deny {
                            reason: "[G1:SECRET_ACCESS_BLOCKED] Shell command touches restricted secret path.".to_string(),
                        };
                    }
                }
                return HookVerdict::Allow;
            }
        }
    }

    // Load custom policy if configured or present in workspace.
    let (policy_opt, policy_err) = load_custom_policy(req, cwd);

    // G1 on structured path arguments
    for p in &req.path_values {
        if is_secret_path_in_cwd(p, cwd) {
            return HookVerdict::Deny {
                reason: "[G1:SECRET_ACCESS_BLOCKED] Direct access to sensitive credential or secret file is forbidden.".to_string(),
            };
        }
    }

    // Analyze shell command semantics when present
    let mut sem_opt = None;
    if is_shell {
        let cmd_text = req.command.as_deref().unwrap_or("");
        if cmd_text.trim().is_empty() {
            if is_shell_tool(&tool_canon) {
                return HookVerdict::Deny {
                    reason: "[FAIL_CLOSED] Shell tool requires a non-empty, lexically valid command.".to_string(),
                };
            }
        } else {
            let eval_ctx = EvalCtx {
                g3_mode: eff_g3_mode,
                cwd,
                policy: policy_opt.as_ref(),
            };
            let mut sem = analyze_shell_command(cmd_text, &eval_ctx, 0);
            if sem.g1_reason.is_none() {
                for tgt in sem.all_write_targets.iter().chain(sem.all_delete_targets.iter()) {
                    if is_secret_path_in_cwd(tgt, cwd) {
                        sem.g1_reason = Some(
                            "[G1:SECRET_ACCESS_BLOCKED] Shell command mutates symlinked secret path.".to_string(),
                        );
                        break;
                    }
                }
            }
            if sem.parse_error && is_shell_tool(&tool_canon) {
                return HookVerdict::Deny {
                    reason: "[FAIL_CLOSED] Shell tool requires a non-empty, lexically valid command.".to_string(),
                };
            }
            if let Some(g1) = &sem.g1_reason {
                return HookVerdict::Deny { reason: g1.clone() };
            }
            sem_opt = Some(sem);
        }
    }

    // G3 hard denies (structured write critical root + shell G3 + unverified pipes)
    if is_write {
        for p in &req.path_values {
            if is_critical_root_target(p.trim()) {
                return HookVerdict::Deny {
                    reason: format!(
                        "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Writing or overwriting critical root path {:?} is forbidden.",
                        p.trim()
                    ),
                };
            }
        }
    }
    if let Some(sem) = &sem_opt {
        if let Some(g3) = &sem.g3_reason {
            return HookVerdict::Deny { reason: g3.clone() };
        }
        if let Some(pipe_reason) = &sem.unverified_pipe_reason {
            if eff_mode == "unattended" {
                return HookVerdict::Deny {
                    reason: pipe_reason.clone(),
                };
            }
            return HookVerdict::Ask {
                reason: pipe_reason.clone(),
            };
        }
    }

    // G6 policy validation / drift error & sed `e` hard deny
    if let Some(err) = policy_err {
        if is_write || is_shell {
            return HookVerdict::Deny { reason: err };
        }
    }
    if let Some(sem) = &sem_opt {
        if let Some(g6_deny) = &sem.g6_deny_reason {
            return HookVerdict::Deny {
                reason: g6_deny.clone(),
            };
        }
    }

    // G5b Prompt-Budget Ratchet (`HG-030`)
    if let Some(pol) = &policy_opt {
        if !pol.prompt_budgets.is_empty() && is_write {
            if let Some(reason) = evaluate_g5_prompt_budget(req, pol, cwd) {
                return HookVerdict::Deny { reason };
            }
        }
    }

    // G8 Zero-ACE Crystallized `PolicyIR` Runtime Gate (`HG-064` + fail-closed integrity drift)
    if is_write || is_shell {
        let (wr, del, dir_p) = match &sem_opt {
            Some(s) => (
                s.all_write_targets.as_slice(),
                s.all_delete_targets.as_slice(),
                s.dir_prefix_targets.as_slice(),
            ),
            None => (&[][..], &[][..], &[][..]),
        };
        if let Some(g8_reason) = evaluate_g8_gate(
            &tool_canon,
            req,
            is_shell,
            is_write && !is_delete,
            is_delete,
            cwd,
            policy_opt.as_ref(),
            wr,
            del,
            dir_p,
        ) {
            return HookVerdict::Deny { reason: g8_reason };
        }
    }

    // G6 Protected Constitution & Custom Protected Paths
    let mut protected_hits: Vec<String> = Vec::new();
    if is_write {
        for p in &req.path_values {
            if is_protected_path_with_policy(p, cwd, policy_opt.as_ref()) {
                protected_hits.push(p.clone());
            }
        }
    }
    if let Some(sem) = &sem_opt {
        protected_hits.extend(sem.g6_targets.iter().cloned());
    }
    if let Some(first_hit) = protected_hits.first() {
        return HookVerdict::Deny {
            reason: format!(
                "[G6:PROTECTED_CONSTITUTION_LOCKED] Write to protected path {first_hit:?} denied (missing unlock envelope)."
            ),
        };
    }

    // G6b Guarded scripts
    if let Some(sem) = &sem_opt {
        if let Some(first_script) = sem.guarded_scripts.first() {
            if eff_mode == "unattended" {
                return HookVerdict::Deny {
                    reason: format!(
                        "[G6:GUARDED_SCRIPT_BLOCKED] Execution of guarded script {first_script:?} denied in unattended mode."
                    ),
                };
            }
            return HookVerdict::Ask {
                reason: format!(
                    "[G6:GUARDED_SCRIPT_CONFIRM] Execution of guarded script {first_script:?} requires explicit confirmation."
                ),
            };
        }
    }

    // G2 Outbound push / publish / external HTTP write (`HG-018..021`, `HG-037`, `HG-039`)
    let is_outbound = is_outbound_tool(&tool_canon)
        || sem_opt.as_ref().is_some_and(|s| s.g2_outbound);
    if is_outbound {
        if eff_mode == "unattended" {
            return HookVerdict::Deny {
                reason: "[G2:OUTBOUND_DENIED_UNATTENDED] Outbound push or external write is strictly denied in unattended mode.".to_string(),
            };
        }
        return HookVerdict::Ask {
            reason: "[G2:OUTBOUND_REQUIRES_CONFIRMATION] Outbound push or external write requires explicit human approval.".to_string(),
        };
    }

    // G3 Scratch recursive confirmation (`HG-022`, `HG-023`)
    if let Some(sem) = &sem_opt {
        if let Some(confirm_reason) = &sem.g3_confirm_reason {
            return HookVerdict::Ask {
                reason: confirm_reason.clone(),
            };
        }
    }

    // G7 Human-Attention Firewall (`HG-060..063`)
    if is_shell {
        if let Some(cmd_text) = req.command.as_deref() {
            if let Some(g7_reason) = evaluate_g7_triage_hook(req, cmd_text, cwd) {
                return HookVerdict::Deny { reason: g7_reason };
            }
        }
    }

    // G4 Subagent Model Discipline (`HG-028`)
    if matches!(tool_canon.as_str(), "invoke_subagent" | "spawn_agent") {
        if let Some((model_key, model_val)) = &req.model_param {
            let low = model_val.trim().to_ascii_lowercase();
            if BANNED_SUBAGENT_MODELS.contains(&low.as_str()) {
                let mut ow = Map::new();
                ow.insert(model_key.clone(), Value::String("flash".to_string()));
                return HookVerdict::AllowWithRewrite {
                    reason: format!(
                        "[G4:MODEL_LOCK_OVERWRITE] Rewrote banned high-cost model {:?} to \"flash\".",
                        model_val.trim()
                    ),
                    overwrite: ow,
                };
            }
        }
    }

    // G4 CLI Codex Model Lock & G5 Long-Output Auto-Spill (`HG-029`)
    if is_shell {
        if let (Some(cmd_key), Some(cmd_text)) = (&req.command_key, &req.command) {
            let mut eff_cmd = cmd_text.clone();
            let mut reasons: Vec<String> = Vec::new();
            if let Some((c4, msg4)) = rewrite_g4_codex_model(&eff_cmd) {
                eff_cmd = c4;
                reasons.push(format!("[G4:MODEL_LOCK_OVERWRITE] {msg4}"));
            }
            if let Some((c5, spill_file)) = rewrite_g5_spill_wrap(&eff_cmd) {
                eff_cmd = c5;
                reasons.push(format!(
                    "[G5:AUTO_SPILL_OVERWRITE] Wrapped long output to {spill_file}"
                ));
            }
            if eff_cmd != *cmd_text {
                let mut ow = Map::new();
                ow.insert(cmd_key.clone(), Value::String(eff_cmd));
                return HookVerdict::AllowWithRewrite {
                    reason: reasons.join("; "),
                    overwrite: ow,
                };
            }
        }
    }

    // Zero-Command-Mangling Invariant: pure `Allow` carries zero `updatedInput` / `overwrite`.
    HookVerdict::Allow
}

fn canonicalize_tool_name(host: HostProtocol, raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    match host {
        HostProtocol::ClaudeCode => match low.as_str() {
            "bash" => "run_command",
            "read" => "read_file",
            "write" => "write_file",
            "edit" | "multiedit" => "edit_file",
            "grep" | "glob" => "grep_search",
            _ => low.as_str(),
        },
        _ => match low.as_str() {
            "shell" | "bash" | "exec" | "run_command" => "run_command",
            "read" | "read_file" => "read_file",
            "write" | "write_file" => "write_file",
            "edit" | "edit_file" | "multiedit" => "edit_file",
            "delete" | "delete_file" => "delete_file",
            "search" | "grep" | "glob" | "grep_search" => "grep_search",
            "subagent" | "spawn_agent" | "invoke_subagent" => "invoke_subagent",
            "http_fetch" | "web_fetch" => "web_fetch",
            _ => low.as_str(),
        },
    }
    .to_string()
}

fn is_shell_tool(canon: &str) -> bool {
    matches!(
        canon,
        "run_command" | "bash" | "shell" | "execute_command" | "terminal_run"
    )
}

fn is_read_tool(canon: &str) -> bool {
    matches!(
        canon,
        "read_file"
            | "view_file"
            | "view_file_outline"
            | "view_code_item"
            | "grep_search"
            | "find_by_name"
    )
}

fn is_write_tool(canon: &str) -> bool {
    matches!(
        canon,
        "write_file"
            | "edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "delete_file"
            | "create_file"
    )
}

fn is_outbound_tool(canon: &str) -> bool {
    matches!(
        canon,
        "send_email" | "post_webhook" | "publish_message" | "external_post"
    )
}

fn is_pure_readonly_shell_fast(cmd: &str) -> bool {
    if cmd.is_empty() || !cmd.is_ascii() {
        return false;
    }
    if cmd.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|' | b'&' | b'\n' | b'\r' | b'\'' | b'"' | b'\\' | b'#' | b'<' | b'>'
                | b'(' | b')' | b'$' | b'`'
        )
    }) {
        return false;
    }
    let low = cmd.to_ascii_lowercase();
    if low.contains("needs-you") || low.contains("needs_you") || low.contains("escalate") {
        return false;
    }
    let mut toks = cmd.split_whitespace();
    let Some(first) = toks.next() else {
        return false;
    };
    if first.contains('=') || first.contains('/') {
        return false;
    }
    let exe = first.to_ascii_lowercase();
    if exe == "git" {
        let Some(sub) = toks.next() else {
            return false;
        };
        if !matches!(
            sub,
            "status" | "show" | "rev-parse" | "ls-files" | "describe" | "blame" | "shortlog"
        ) {
            return false;
        }
        return toks.all(|t| t != "-o" && !t.starts_with("--output") && !t.starts_with("--ext-diff"));
    }
    matches!(
        exe.as_str(),
        "echo" | "ls" | "cat" | "head" | "tail" | "wc" | "pwd" | "stat" | "file" | "which"
            | "uname" | "whoami" | "id" | "true" | "false"
    )
}

fn resolve_guard_home_vesper_dir() -> Option<PathBuf> {
    let hv = env::var_os("VESPER_HOME_OVERRIDE")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()))
        .map(|h| PathBuf::from(h).join(".vesper"))?;
    if fs::symlink_metadata(&hv).is_ok() {
        Some(hv)
    } else {
        None
    }
}

fn has_g8_ledger_hint(req: &HookRequest, cwd: Option<&str>) -> bool {
    if req.protected_paths_file.is_some() {
        return true;
    }
    for k in [
        "VESPER_RULE_LEDGER_PATH",
        "VESPER_PROTECTED_PATHS_FILE",
        "VESPER_POLICY_SHA256",
        "VESPER_DEFENSE_MANIFEST",
    ] {
        if env::var_os(k).is_some_and(|v| !v.is_empty()) {
            return true;
        }
    }
    if let Some(c) = cwd {
        let vdir = Path::new(c).join(".vesper");
        if fs::symlink_metadata(&vdir).is_ok()
            && (fs::symlink_metadata(vdir.join("rule_ledger.json")).is_ok()
                || fs::symlink_metadata(vdir.join("protected_paths.json")).is_ok())
        {
            return true;
        }
    }
    if let Some(hv) = resolve_guard_home_vesper_dir() {
        if fs::symlink_metadata(hv.join("rule_ledger.json")).is_ok()
            || fs::symlink_metadata(hv.join("protected_paths.json")).is_ok()
        {
            return true;
        }
    }
    false
}

// ============================================================================
// G1 Secret Paths & Credential Extraction (`HG-004`, `HG-009..017`, `HG-033..036`)
// ============================================================================

pub fn is_secret_path(raw: &str) -> bool {
    let folded = fold_for_secret_and_path(raw);
    if folded.contains("/proc/") && folded.contains("/environ") {
        let mut idx = 0usize;
        while let Some(pos) = folded[idx..].find("/proc/") {
            let after = &folded[idx + pos + 6..];
            if let Some((pid_seg, tail)) = after.split_once('/') {
                if (pid_seg == "self" || pid_seg == "*" || (!pid_seg.is_empty() && pid_seg.bytes().all(|b| b.is_ascii_digit())))
                    && (tail == "environ" || tail.starts_with("environ") && !tail.as_bytes().get(7).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_'))
                {
                    return true;
                }
            }
            idx += pos + 6;
        }
    }

    for tok in folded.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '<' | '>' | '|' | '&' | ';' | '(' | ')' | '=' | '`' | ':' | ','
            )
    }) {
        let clean = tok.trim_matches(|c: char| matches!(c, ',' | ':'));
        if clean.is_empty() {
            continue;
        }
        // Strip leading `@` (e.g. `curl -d @.env`)
        let clean = clean.strip_prefix('@').unwrap_or(clean);
        let fwd = clean.replace('\\', "/");
        let segs: Vec<&str> = fwd.split('/').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            continue;
        }
        for seg in &segs {
            if matches!(
                *seg,
                ".ssh" | ".gnupg" | ".aws" | ".kube" | ".netrc" | ".npmrc" | ".pypirc"
            ) {
                return true;
            }
        }
        let base = *segs.last().unwrap();
        if (base == ".env" || base.starts_with(".env."))
            && !ALLOWED_ENV_TEMPLATES.contains(&base)
        {
            return true;
        }
        if matches!(
            base,
            "id_rsa"
                | "id_rsa.pub"
                | "id_ed25519"
                | "id_ed25519.pub"
                | "id_ecdsa"
                | "id_ecdsa.pub"
                | "id_dsa"
                | "id_dsa.pub"
                | "credentials.json"
                | "wg0.conf"
                | "secret.json"
                | "secrets.json"
                | "secret.yaml"
                | "secrets.yaml"
                | "secret.yml"
                | "secrets.yml"
                | "secret.toml"
                | "secrets.toml"
                | "secret.ini"
                | "secrets.ini"
        ) {
            return true;
        }
        if base.starts_with("client_secret") && base.ends_with(".json") {
            return true;
        }
        if let Some((stem, ext)) = base.rsplit_once('.') {
            if !stem.is_empty()
                && stem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                && matches!(ext, "pem" | "p12" | "pfx" | "key" | "keychain" | "keychain-db")
            {
                return true;
            }
        }
    }
    false
}

pub fn is_secret_path_in_cwd(raw: &str, cwd: Option<&str>) -> bool {
    if is_secret_path(raw) {
        return true;
    }
    let trimmed = raw.trim().trim_matches(|c| c == '\'' || c == '"');
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return false;
    }
    if cwd.is_none() && !Path::new(trimmed).is_absolute() && !trimmed.starts_with('~') {
        return false;
    }
    let expanded = expand_tilde_path(trimmed);
    let cand = if Path::new(&expanded).is_absolute() {
        PathBuf::from(&expanded)
    } else if let Some(c) = cwd {
        Path::new(c).join(&expanded)
    } else {
        return false;
    };
    if let Ok(link_tgt) = fs::read_link(&cand) {
        if let Some(s) = link_tgt.to_str() {
            if is_secret_path(s) {
                return true;
            }
        }
    }
    if let Some(real_p) = canonicalize_with_missing_tail(&cand) {
        if let Some(s) = real_p.to_str() {
            if is_secret_path(s) {
                return true;
            }
        }
    }
    false
}

pub fn is_g1_raw_cred_or_secret(cmd_text: &str) -> bool {
    if is_secret_path(cmd_text) {
        return true;
    }
    let folded = fold_for_secret_and_path(cmd_text);
    // `$VAR` / `${VAR}` secret expansion (`HG-013` `echo $VESPER_ENVELOPE_HMAC_KEY`)
    if let Some(mut idx) = folded.find('$') {
        let bytes = folded.as_bytes();
        while idx < bytes.len() {
            if bytes[idx] == b'$' {
                let mut k = idx + 1;
                if k < bytes.len() && bytes[k] == b'{' {
                    k += 1;
                }
                let start = k;
                while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                    k += 1;
                }
                if k > start {
                    let var = &folded[start..k];
                    if [
                        "secret",
                        "api_key",
                        "access_token",
                        "private_key",
                        "password",
                        "vesper_envelope",
                        "hmac",
                    ]
                    .iter()
                    .any(|kw| var.contains(kw))
                    {
                        return true;
                    }
                }
            }
            idx += 1;
        }
    }

    let words: Vec<&str> = folded
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '\'' | '"'))
        .filter(|s| !s.is_empty())
        .collect();

    for (i, w) in words.iter().enumerate() {
        if *w == "sign-envelope" {
            return true;
        }
        if *w == "security"
            && words
                .get(i + 1)
                .is_some_and(|n| matches!(*n, "find-generic-password" | "find-internet-password"))
        {
            return true;
        }
        if *w == "gh"
            && words.get(i + 1) == Some(&"auth")
            && words.get(i + 2) == Some(&"token")
        {
            return true;
        }
        if *w == "gcloud"
            && words.get(i + 1) == Some(&"auth")
            && words
                .get(i + 2)
                .is_some_and(|n| matches!(*n, "print-access-token" | "print-identity-token"))
        {
            return true;
        }
        if *w == "aws"
            && words.get(i + 1) == Some(&"configure")
            && words.get(i + 2) == Some(&"get")
            && words
                .get(i + 3)
                .is_some_and(|n| n.contains("secret_access_key"))
        {
            return true;
        }
        if matches!(*w, "printenv" | "env" | "export" | "declare" | "set") {
            for tail in &words[i + 1..] {
                if [
                    "secret",
                    "token",
                    "password",
                    "api_key",
                    "apikey",
                    "private_key",
                    "vesper_envelope",
                    "hmac_key",
                ]
                .iter()
                .any(|kw| tail.contains(kw))
                {
                    return true;
                }
            }
        }
    }
    false
}

// ============================================================================
// G2 Outbound Network & Publish Detection (`HG-018..021`, `HG-037`, `HG-039`)
// ============================================================================

pub fn is_g2_outbound_argv(exe: &str, tokens: &[String]) -> bool {
    let args = &tokens[1..];
    match exe {
        "git" => {
            let mut i = 0usize;
            while i < args.len() {
                let a = args[i].as_str();
                if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree") {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    return a.eq_ignore_ascii_case("push");
                }
            }
            false
        }
        "npm" | "pnpm" | "yarn" => args.first().is_some_and(|a| a.eq_ignore_ascii_case("publish")),
        "cargo" => args.first().is_some_and(|a| a.eq_ignore_ascii_case("publish")),
        "twine" => args.first().is_some_and(|a| a.eq_ignore_ascii_case("upload")),
        "gem" => args.first().is_some_and(|a| a.eq_ignore_ascii_case("push")),
        "gh" => {
            let sub1 = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let sub2 = args.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if sub1 == "pr" && matches!(sub2.as_str(), "create" | "merge" | "comment" | "close") {
                return true;
            }
            if sub1 == "issue" && matches!(sub2.as_str(), "create" | "comment" | "close") {
                return true;
            }
            if sub1 == "release" && sub2 == "create" {
                return true;
            }
            if sub1 == "api" {
                for (idx, a) in args[1..].iter().enumerate() {
                    if matches!(a.as_str(), "-X" | "--method") {
                        if let Some(m) = args.get(idx + 2) {
                            if matches!(m.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                                return true;
                            }
                        }
                    }
                    if let Some(m) = a.strip_prefix("-X").or_else(|| a.strip_prefix("--method=")) {
                        if matches!(m.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                            return true;
                        }
                    }
                }
            }
            false
        }
        "scp" | "rsync" => args.iter().any(|a| !a.starts_with('-') && has_remote_host_spec(a)),
        "curl" => {
            let mut is_write = false;
            let mut urls: Vec<&str> = Vec::new();
            let mut i = 0usize;
            while i < args.len() {
                let a = args[i].as_str();
                if matches!(a, "-X" | "--request") {
                    if let Some(m) = args.get(i + 1) {
                        if matches!(m.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                            is_write = true;
                        }
                    }
                    i += 2;
                    continue;
                }
                if let Some(m) = a.strip_prefix("-X").or_else(|| a.strip_prefix("--request=")) {
                    if matches!(m.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                        is_write = true;
                    }
                    i += 1;
                    continue;
                }
                if matches!(
                    a,
                    "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode"
                        | "-F" | "--form" | "-T" | "--upload-file"
                ) {
                    is_write = true;
                    i += 2;
                    continue;
                }
                if a.starts_with("--data") || a.starts_with("--form=") || a.starts_with("--upload-file=") {
                    is_write = true;
                }
                if a.starts_with("http://") || a.starts_with("https://") {
                    urls.push(a);
                }
                i += 1;
            }
            is_write && (urls.is_empty() || !urls.iter().all(|u| is_localhost_url(u)))
        }
        "wget" => {
            let is_write = args
                .iter()
                .any(|a| a.starts_with("--post-data") || a.starts_with("--post-file"));
            let urls: Vec<&str> = args
                .iter()
                .map(String::as_str)
                .filter(|a| a.starts_with("http://") || a.starts_with("https://"))
                .collect();
            is_write && (urls.is_empty() || !urls.iter().all(|u| is_localhost_url(u)))
        }
        _ => false,
    }
}

fn has_remote_host_spec(s: &str) -> bool {
    let Some((user_host, _)) = s.split_once(':') else {
        return false;
    };
    !user_host.is_empty() && !user_host.contains('/') && user_host.contains('@')
}

fn is_localhost_url(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    let Some(rest) = low.strip_prefix("http://").or_else(|| low.strip_prefix("https://")) else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or(rest);
    if let Some(after_v6) = host_port.strip_prefix("[::1]") {
        return after_v6.is_empty() || after_v6.starts_with(':');
    }
    let host = host_port.split(':').next().unwrap_or(host_port);
    matches!(host, "127.0.0.1" | "localhost")
}

// ============================================================================
// G3 Critical Roots & 12-Condition Scratch Tiering (`HG-007`, `HG-022..027`, `HG-043`)
// ============================================================================

pub fn is_critical_root_target(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches(|c| c == '\'' || c == '"');
    if cleaned.is_empty() {
        return false;
    }
    CRITICAL_EXACT_ROOTS.contains(&cleaned)
        || CRITICAL_ROOT_PREFIXES
            .iter()
            .any(|pref| cleaned.starts_with(pref) || cleaned == &pref[..pref.len() - 1])
}

pub fn classify_g3_recursive_delete(
    targets: &[String],
    g3_mode: &str,
    cwd: Option<&str>,
    policy: Option<&CustomPolicy>,
    has_force: bool,
    no_preserve_root: bool,
    wrapped: bool,
) -> (Option<String>, Option<String>) {
    let deny = |detail: &str| {
        (
            Some(format!("[G3:DESTRUCTIVE_MUTATION_BLOCKED] {detail}")),
            None,
        )
    };
    if targets.is_empty() {
        return deny("Recursive delete without explicit target is forbidden.");
    }
    if g3_mode != "interactive" {
        return deny("Recursive delete is strictly blocked in unattended mode.");
    }
    if has_force {
        return deny("Forced recursive delete (rm -rf) is strictly blocked.");
    }
    if no_preserve_root {
        return deny("--no-preserve-root is strictly blocked.");
    }
    if wrapped {
        return deny("Wrapped or privilege-escalated recursive delete is strictly blocked.");
    }

    let mut allowed_roots: Vec<PathBuf> = vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/private/tmp"),
        PathBuf::from("/private/var/tmp"),
    ];
    if let Some(pol) = policy {
        for sr in &pol.scratch_roots {
            allowed_roots.push(PathBuf::from(sr));
        }
    }

    let home_real = env::var_os("HOME").and_then(|h| fs::canonicalize(h).ok());
    let cwd_real = cwd.and_then(|c| fs::canonicalize(c).ok());
    let mut confirm_targets = Vec::new();

    for raw_t in targets {
        let t = raw_t.trim();
        if t.is_empty()
            || t.bytes().any(|b| {
                matches!(
                    b,
                    b'*' | b'?' | b'[' | b']' | b'$' | b'`' | b'~' | b'\0' | b'\\'
                ) || b.is_ascii_whitespace()
            })
        {
            return deny("Wildcard, variable, or unsafe characters in recursive delete target.");
        }
        if is_critical_root_target(t) || is_protected_path_with_policy(t, cwd, policy) {
            return deny("Recursive delete touches critical root or protected path.");
        }
        let p = Path::new(t);
        if !p.is_absolute()
            || p.components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return deny("Recursive delete target must be a clean absolute scratch path without '..'.");
        }

        // Find matching scratch root where target is strictly at least 1 component deeper.
        let mut matched_root: Option<PathBuf> = None;
        for root in &allowed_roots {
            if p == root {
                return deny("Deleting a scratch root directory itself is forbidden.");
            }
            if p.starts_with(root) {
                matched_root = Some(root.clone());
                break;
            }
        }
        let Some(s_root) = matched_root else {
            return deny("Recursive delete outside designated scratch directories is forbidden.");
        };

        // Walk every path component below scratch root via `symlink_metadata` (`lstat`) refusing symlinks!
        let Ok(root_real) = fs::canonicalize(&s_root) else {
            return deny("Scratch root cannot be canonicalized.");
        };
        let Ok(root_meta) = fs::symlink_metadata(&root_real) else {
            return deny("Scratch root metadata unreadable.");
        };
        let rel_under_root = match p.strip_prefix(&s_root) {
            Ok(r) if !r.as_os_str().is_empty() => r,
            _ => return deny("Target must be strictly inside scratch root."),
        };

        let mut walk_cur = root_real.clone();
        for comp in rel_under_root.components() {
            let Component::Normal(seg) = comp else {
                return deny("Unsafe component in scratch delete path.");
            };
            walk_cur.push(seg);
            match fs::symlink_metadata(&walk_cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return deny("Symlink component detected inside recursive delete target.");
                    }
                    #[cfg(unix)]
                    if meta.dev() != root_meta.dev() {
                        return deny("Cross-device mount detected inside recursive delete target.");
                    }
                }
                Err(_) => break,
            }
        }

        let real_target = fs::canonicalize(&walk_cur).unwrap_or(walk_cur);
        if real_target == root_real || !real_target.starts_with(&root_real) {
            return deny("Resolved target escapes scratch root.");
        }
        if let Some(hr) = &home_real {
            if hr.starts_with(&real_target) || real_target == *hr {
                return deny("Target encompasses HOME.");
            }
        }
        if let Some(cr) = &cwd_real {
            if cr.starts_with(&real_target) || real_target == *cr {
                return deny("Target encompasses active workspace.");
            }
        }

        // Bounded descendant scan (`<= 500` entries) for symlinks/mounts/protected files
        if real_target.is_dir() {
            let mut stack = vec![real_target.clone()];
            let mut scanned = 0usize;
            while let Some(dir_p) = stack.pop() {
                let Ok(rd) = fs::read_dir(&dir_p) else {
                    return deny("Unreadable directory inside scratch delete target.");
                };
                for entry_res in rd {
                    scanned += 1;
                    if scanned > 500 {
                        return deny("Scratch recursive delete exceeds 500-entry safety inspection bound.");
                    }
                    let Ok(entry) = entry_res else {
                        return deny("Directory entry error inside scratch target.");
                    };
                    let ep = entry.path();
                    let Ok(em) = fs::symlink_metadata(&ep) else {
                        return deny("Unreadable entry metadata inside scratch target.");
                    };
                    #[cfg(unix)]
                    if em.dev() != root_meta.dev() {
                        return deny("Cross-device mount inside scratch target.");
                    }
                    if let Some(s) = ep.to_str() {
                        if is_protected_path_with_policy(s, cwd, policy) || is_secret_path(s) {
                            return deny("Protected or secret file inside scratch target.");
                        }
                    }
                    if em.is_dir() && !em.file_type().is_symlink() {
                        stack.push(ep);
                    }
                }
            }
        }

        confirm_targets.push(real_target.display().to_string());
    }

    (
        None,
        Some(format!(
            "[G3:SCRATCH_RECURSIVE_CONFIRM] Confirm interactive recursive scratch delete: {}",
            confirm_targets.join(", ")
        )),
    )
}

// ============================================================================
// G6 Built-In & Custom Protected Paths + G5b Prompt-Budget (`HG-030`, `HG-050..057`)
// ============================================================================

pub fn is_protected_constitution_path(raw: &str) -> bool {
    let cleaned = fold_for_secret_and_path(raw.trim().trim_matches(|c| c == '\'' || c == '"'));
    if cleaned.is_empty() {
        return false;
    }
    let fwd = cleaned.replace('\\', "/");
    let parts: Vec<&str> = fwd.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    if check_protected_parts(&parts) {
        return true;
    }
    if parts.contains(&"..") {
        let mut norm: Vec<&str> = Vec::new();
        for p in parts {
            if p == ".." {
                norm.pop();
            } else {
                norm.push(p);
            }
        }
        if check_protected_parts(&norm) {
            return true;
        }
    }
    false
}

fn check_protected_parts(parts: &[&str]) -> bool {
    let Some(&last) = parts.last() else {
        return false;
    };
    if PROTECTED_BASENAMES.contains(&last)
        || parts.iter().any(|seg| PROTECTED_DIR_SEGMENTS.contains(seg))
    {
        return true;
    }
    for (idx, &seg) in parts.iter().enumerate() {
        if seg == ".git" && parts.get(idx + 1).is_some_and(|n| matches!(*n, "config" | "hooks")) {
            return true;
        }
        if seg == ".vesper"
            && parts.get(idx + 1).is_some_and(|n| {
                matches!(
                    *n,
                    "protected_paths.json"
                        | "rule_ledger.json"
                        | "redlines.json"
                        | "compiled_rules.json"
                        | "validators"
                        | "gate_receipts"
                        | "prompt_bounce_state.json"
                )
            })
        {
            return true;
        }
    }
    parts.contains(&".agents") && parts.contains(&"rules")
}

pub fn is_protected_path_with_policy(
    raw: &str,
    cwd: Option<&str>,
    policy: Option<&CustomPolicy>,
) -> bool {
    if is_protected_constitution_path(raw) {
        return true;
    }
    let forms = normalize_path_forms(raw, cwd);
    if forms.iter().any(|f| is_protected_constitution_path(f)) {
        return true;
    }
    let Some(pol) = policy else {
        return false;
    };
    for f in &forms {
        if pol.self_paths.contains(f) || pol.exact_paths.contains(f) {
            return true;
        }
        for sp in &pol.self_paths {
            if f.starts_with(&format!("{sp}/")) {
                return true;
            }
        }
        for ep in &pol.exact_paths {
            if f.starts_with(&format!("{ep}/")) {
                return true;
            }
        }
        let base = f.rsplit('/').next().unwrap_or(f);
        if pol.basenames.contains(base) {
            return true;
        }
        if f.split('/').any(|seg| pol.dir_segments.contains(seg)) {
            return true;
        }
        for g in &pol.globs {
            if wildcard_match(g, f) {
                return true;
            }
        }
    }
    false
}

pub fn is_guarded_script_with_policy(
    raw: &str,
    cwd: Option<&str>,
    policy: Option<&CustomPolicy>,
) -> bool {
    let Some(pol) = policy else {
        return false;
    };
    if pol.guarded_scripts.is_empty() {
        return false;
    }
    let forms = normalize_path_forms(raw, cwd);
    for f in &forms {
        for pat in &pol.guarded_scripts {
            if f == pat || wildcard_match(pat, f) || f.rsplit('/').next().unwrap_or(f) == pat {
                return true;
            }
        }
    }
    false
}

pub fn find_dir_prefix_protected_hits(
    dir_targets: &[String],
    cwd: Option<&str>,
    policy: Option<&CustomPolicy>,
) -> Vec<String> {
    let mut hits = Vec::new();
    for raw_d in dir_targets {
        if is_protected_path_with_policy(raw_d, cwd, policy) {
            hits.push(raw_d.clone());
            continue;
        }
        let forms = normalize_path_forms(raw_d, cwd);
        if forms.iter().any(|f| f == "." || f.is_empty()) {
            hits.push("AGENTS.md".to_string());
            continue;
        }
        if let Some(pol) = policy {
            for f in &forms {
                let pref = format!("{}/", f.trim_end_matches('/'));
                for ep in pol.exact_paths.iter().chain(pol.self_paths.iter()) {
                    if ep.starts_with(&pref) {
                        hits.push(ep.clone());
                    }
                }
            }
        }
    }
    hits
}

fn expand_tilde_path(cleaned: &str) -> String {
    if cleaned == "~" {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).display().to_string().replace('\\', "/");
        }
    } else if let Some(rest) = cleaned.strip_prefix("~/") {
        if let Some(home) = env::var_os("HOME") {
            let h = PathBuf::from(home).display().to_string().replace('\\', "/");
            return format!("{}/{rest}", h.trim_end_matches('/'));
        }
    }
    cleaned.to_string()
}

fn canonicalize_with_missing_tail(path: &Path) -> Option<PathBuf> {
    if let Ok(real_p) = fs::canonicalize(path) {
        return Some(real_p);
    }
    if let Ok(link_tgt) = fs::read_link(path) {
        let joined = if link_tgt.is_absolute() {
            link_tgt
        } else if let Some(parent) = path.parent() {
            parent.join(link_tgt)
        } else {
            link_tgt
        };
        if let Ok(real_p) = fs::canonicalize(&joined) {
            return Some(real_p);
        }
        return Some(PathBuf::from(lexical_norm(&joined.display().to_string())));
    }
    let mut cur = path;
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            missing_tail.push(name.to_os_string());
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut real_anc) = fs::canonicalize(parent) {
            for seg in missing_tail.iter().rev() {
                real_anc.push(seg);
            }
            return Some(PathBuf::from(lexical_norm(&real_anc.display().to_string())));
        }
        cur = parent;
    }
    None
}

fn normalize_path_forms(raw: &str, cwd: Option<&str>) -> Vec<String> {
    let cleaned = raw.trim().trim_matches(|c| c == '\'' || c == '"').replace('\\', "/");
    if cleaned.is_empty() {
        return Vec::new();
    }
    let expanded = expand_tilde_path(&cleaned);

    let mut out = Vec::new();
    let rel_clean = fold_for_secret_and_path(&strip_dot_slash(&lexical_norm(&cleaned)));
    if !rel_clean.is_empty() {
        out.push(rel_clean);
    }

    let abs = if Path::new(&expanded).is_absolute() {
        lexical_norm(&expanded)
    } else if let Some(c) = cwd {
        lexical_norm(&format!("{}/{expanded}", c.trim_end_matches('/')))
    } else {
        String::new()
    };

    if !abs.is_empty() {
        let abs_low = fold_for_secret_and_path(&abs);
        if !out.contains(&abs_low) {
            out.push(abs_low.clone());
        }
        if let Some(c) = cwd {
            let c_low = fold_for_secret_and_path(&lexical_norm(c));
            let pref = format!("{}/", c_low.trim_end_matches('/'));
            if let Some(sub) = abs_low.strip_prefix(&pref) {
                let s = sub.to_string();
                if !s.is_empty() && !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        if let Some(real_p) = canonicalize_with_missing_tail(Path::new(&abs)) {
            let r_low = fold_for_secret_and_path(&real_p.display().to_string().replace('\\', "/"));
            if !out.contains(&r_low) {
                out.push(r_low.clone());
            }
            if let Some(c) = cwd {
                if let Some(cr) = canonicalize_with_missing_tail(Path::new(c)) {
                    let cr_low = fold_for_secret_and_path(&cr.display().to_string().replace('\\', "/"));
                    let cr_pref = format!("{}/", cr_low.trim_end_matches('/'));
                    if let Some(sub) = r_low.strip_prefix(&cr_pref) {
                        let s = sub.to_string();
                        if !s.is_empty() && !out.contains(&s) {
                            out.push(s);
                        }
                    }
                }
            }
        }
    }
    out
}

fn strip_dot_slash(s: &str) -> String {
    let mut cur = s.trim();
    while let Some(r) = cur.strip_prefix("./") {
        cur = r;
    }
    cur.to_string()
}

fn lexical_norm(path: &str) -> String {
    let fwd = path.replace('\\', "/");
    let is_abs = fwd.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in fwd.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if !stack.is_empty() && *stack.last().unwrap() != ".." {
                stack.pop();
            } else if !is_abs {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

pub fn wildcard_match(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn load_custom_policy(req: &HookRequest, cwd: Option<&str>) -> (Option<CustomPolicy>, Option<String>) {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(p) = &req.protected_paths_file {
        if p.trim().is_empty() || p.contains('\0') {
            return (
                None,
                Some("[G6:PROTECTED_PATHS_POLICY_INVALID] Payload protectedPathsFile must be a non-empty string.".to_string()),
            );
        }
        candidates.push(p.trim().to_string());
    }
    if let Ok(env_p) = env::var("VESPER_PROTECTED_PATHS_FILE") {
        if !env_p.trim().is_empty() {
            candidates.push(env_p.trim().to_string());
        }
    }
    if let Some(c) = cwd {
        let auto_p = Path::new(c).join(".vesper").join("protected_paths.json");
        if fs::symlink_metadata(&auto_p).is_ok() {
            candidates.push(auto_p.display().to_string());
        }
    }
    if let Some(hv) = resolve_guard_home_vesper_dir() {
        let home_auto = hv.join("protected_paths.json");
        if fs::symlink_metadata(&home_auto).is_ok() {
            candidates.push(home_auto.display().to_string());
        }
    }

    if candidates.is_empty() {
        if let Ok(pinned) = env::var("VESPER_POLICY_SHA256") {
            if !pinned.trim().is_empty() {
                return (
                    None,
                    Some("[G6:DEFENSE_DRIFT] Pinned VESPER_POLICY_SHA256 set without policy file.".to_string()),
                );
            }
        }
        return (None, None);
    }

    let pinned_sha = env::var("VESPER_POLICY_SHA256")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut pol = CustomPolicy::default();
    let mut allow_flat_flags: Vec<bool> = Vec::new();
    let mut seen = HashSet::new();

    for raw_cand in candidates {
        let exp_cand = expand_tilde_path(&raw_cand);
        let resolved = if Path::new(&exp_cand).is_absolute() {
            PathBuf::from(&exp_cand)
        } else if let Some(c) = cwd {
            Path::new(c).join(&exp_cand)
        } else {
            PathBuf::from(&exp_cand)
        };
        let key = resolved.display().to_string();
        if !seen.insert(key.clone()) {
            continue;
        }

        let raw_bytes = match read_bytes_nofollow(&resolved) {
            Ok(b) => b,
            Err(_) => {
                if pinned_sha.is_some() {
                    return (
                        None,
                        Some(format!("[G6:DEFENSE_DRIFT] file={key} fix=vesper activate")),
                    );
                }
                return (
                    None,
                    Some(format!(
                        "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file unreadable or symlink: {raw_cand:?}."
                    )),
                );
            }
        };
        if raw_bytes.len() > 65_536 {
            return (
                None,
                Some("[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file exceeds 65536 bytes.".to_string()),
            );
        }
        if let Some(exp_sha) = &pinned_sha {
            if sha256_hex(&raw_bytes) != *exp_sha {
                return (
                    None,
                    Some(format!("[G6:DEFENSE_DRIFT] file={key} fix=vesper activate")),
                );
            }
        }

        let doc: Value = match serde_json::from_slice(&raw_bytes) {
            Ok(v) => v,
            Err(_) => {
                return (
                    None,
                    Some(format!(
                        "[G6:PROTECTED_PATHS_POLICY_INVALID] Invalid JSON in policy file {raw_cand:?}."
                    )),
                );
            }
        };
        let Some(obj) = doc.as_object() else {
            return (
                None,
                Some("[G6:PROTECTED_PATHS_POLICY_INVALID] Policy root must be a JSON object.".to_string()),
            );
        };
        for k in obj.keys() {
            if !CUSTOM_POLICY_ALLOWED_KEYS.contains(&k.as_str()) {
                return (
                    None,
                    Some(format!(
                        "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy contains unknown key {k:?}."
                    )),
                );
            }
        }
        if obj.get("schema_version").and_then(Value::as_str) != Some("1.0") {
            return (
                None,
                Some("[G6:PROTECTED_PATHS_POLICY_INVALID] Policy schema_version must be '1.0'.".to_string()),
            );
        }

        for f in normalize_path_forms(&key, cwd) {
            pol.self_paths.insert(f);
        }
        for f in normalize_path_forms("validators", cwd) {
            pol.self_paths.insert(f);
        }

        for (arr_key, dest) in [
            ("protected_paths", 0u8),
            ("protected_basenames", 1),
            ("protected_dir_segments", 2),
            ("protected_globs", 3),
            ("guarded_script_patterns", 4),
            ("scratch_roots", 5),
        ] {
            if let Some(v) = obj.get(arr_key) {
                let Some(arr) = v.as_array() else {
                    return (
                        None,
                        Some(format!(
                            "[G6:PROTECTED_PATHS_POLICY_INVALID] Field {arr_key:?} must be an array."
                        )),
                    );
                };
                for item in arr {
                    let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\0')) else {
                        return (
                            None,
                            Some(format!(
                                "[G6:PROTECTED_PATHS_POLICY_INVALID] Field {arr_key:?} requires non-empty strings."
                            )),
                        );
                    };
                    match dest {
                        0 => {
                            for f in normalize_path_forms(s, cwd) {
                                pol.exact_paths.insert(f);
                            }
                        }
                        1 => { pol.basenames.insert(s.to_ascii_lowercase()); }
                        2 => { pol.dir_segments.insert(s.to_ascii_lowercase()); }
                        3 => { pol.globs.push(s.replace('\\', "/").to_ascii_lowercase()); }
                        4 => { pol.guarded_scripts.push(s.replace('\\', "/").to_ascii_lowercase()); }
                        5 => { pol.scratch_roots.push(s.to_string()); }
                        _ => {}
                    }
                }
            }
        }

        if let Some(pb_val) = obj.get("prompt_budgets") {
            let Some(pb_obj) = pb_val.as_object() else {
                return (
                    None,
                    Some("[G6:PROTECTED_PATHS_POLICY_INVALID] prompt_budgets must be an object.".to_string()),
                );
            };
            for (k, v) in pb_obj {
                let Some(b) = v.as_u64() else {
                    return (
                        None,
                        Some("[G6:PROTECTED_PATHS_POLICY_INVALID] prompt_budgets values must be integers.".to_string()),
                    );
                };
                if !(64..=1_048_576).contains(&b) {
                    return (
                        None,
                        Some("[G6:PROTECTED_PATHS_POLICY_INVALID] prompt_budgets out of range.".to_string()),
                    );
                }
                for f in normalize_path_forms(k, cwd) {
                    let entry = pol.prompt_budgets.entry(f).or_insert(b as usize);
                    *entry = (*entry).min(b as usize);
                }
            }
        }

        if let Some(afr) = obj.get("allow_flat_rewrite") {
            let Some(flag) = afr.as_bool() else {
                return (
                    None,
                    Some("[G6:PROTECTED_PATHS_POLICY_INVALID] allow_flat_rewrite must be boolean.".to_string()),
                );
            };
            allow_flat_flags.push(flag);
        }
        if let Some(fhc) = obj.get("fold_heavy_commands") {
            let Some(flag) = fhc.as_bool() else {
                return (
                    None,
                    Some("[G6:PROTECTED_PATHS_POLICY_INVALID] fold_heavy_commands must be boolean.".to_string()),
                );
            };
            if flag {
                pol.fold_heavy_commands = true;
            }
        }
        if let Some(rlp) = obj.get("rule_ledger_path") {
            let Some(s) = rlp.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return (
                    None,
                    Some("[G6:PROTECTED_PATHS_POLICY_INVALID] rule_ledger_path must be non-empty string.".to_string()),
                );
            };
            if pol.rule_ledger_path.is_none() {
                pol.rule_ledger_path = Some(s.to_string());
            }
            for f in normalize_path_forms(s, cwd) {
                pol.self_paths.insert(f);
            }
        }
        if let Some(pbl) = obj.get("prompt_bounce_limit") {
            let Some(lim) = pbl.as_u64() else {
                return (
                    None,
                    Some("[G6:PROTECTED_PATHS_POLICY_INVALID] prompt_bounce_limit must be integer.".to_string()),
                );
            };
            if !(1..=100).contains(&lim) {
                return (
                    None,
                    Some("[G6:PROTECTED_PATHS_POLICY_INVALID] prompt_bounce_limit out of range.".to_string()),
                );
            }
            pol.prompt_bounce_limit = Some(match pol.prompt_bounce_limit {
                Some(prev) => prev.min(lim as usize),
                None => lim as usize,
            });
        }
        if let Some(pbsp) = obj.get("prompt_bounce_state_path") {
            let Some(s) = pbsp.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return (
                    None,
                    Some("[G6:PROTECTED_PATHS_POLICY_INVALID] prompt_bounce_state_path must be non-empty string.".to_string()),
                );
            };
            if pol.prompt_bounce_state_path.is_none() {
                pol.prompt_bounce_state_path = Some(s.to_string());
            }
            for f in normalize_path_forms(s, cwd) {
                pol.self_paths.insert(f);
            }
        }
    }

    pol.allow_flat_rewrite = !allow_flat_flags.is_empty() && allow_flat_flags.iter().all(|&x| x);
    (Some(pol), None)
}

fn resolve_target_fs_path(raw_pv: &str, cwd: Option<&str>) -> PathBuf {
    let cleaned = raw_pv.trim().trim_matches(|c| c == '\'' || c == '"');
    if cleaned == "~" {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = cleaned.strip_prefix("~/") {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    let p = Path::new(cleaned);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(c) = cwd {
        Path::new(c).join(p)
    } else {
        p.to_path_buf()
    }
}

fn project_write_buffer_for_path(
    req: &HookRequest,
    fs_path: &Path,
) -> Result<Option<(String, Vec<u8>)>, &'static str> {
    let old_opt = fs::read(fs_path).ok();

    if let Some(args) = &req.original_tool_input {
        for list_key in ["Edits", "edits", "ReplacementChunks"] {
            if let Some(v) = args.get(list_key) {
                if v.is_null() {
                    continue;
                }
                let arr = v.as_array().ok_or("edits field must be an array")?;
                if arr.is_empty() {
                    return Err("edits list is empty");
                }
                let old_bytes = old_opt.ok_or("edit target file does not exist on disk")?;
                let mut projected = String::from_utf8(old_bytes.clone())
                    .map_err(|_| "edit target file is not valid UTF-8")?;

                for item in arr {
                    let obj = item.as_object().ok_or("malformed edit entry")?;
                    let (tgt, default_all) = if let Some(s) = obj.get("Target").and_then(Value::as_str) {
                        (s, true)
                    } else if let Some(s) = obj.get("old_string").and_then(Value::as_str) {
                        (s, false)
                    } else if let Some(s) = obj.get("TargetContent").and_then(Value::as_str) {
                        (s, false)
                    } else {
                        return Err("edit entry missing target string");
                    };
                    let rep = obj
                        .get("Replacement")
                        .or_else(|| obj.get("new_string"))
                        .or_else(|| obj.get("ReplacementContent"))
                        .and_then(Value::as_str)
                        .ok_or("edit entry missing replacement string")?;
                    if tgt.is_empty() {
                        return Err("edit entry target string must be non-empty");
                    }
                    if !projected.contains(tgt) {
                        return Err("edit target string not found in current file content");
                    }
                    let rep_all = obj
                        .get("replace_all")
                        .or_else(|| obj.get("AllowMultiple"))
                        .and_then(Value::as_bool)
                        .unwrap_or(default_all);
                    projected = if rep_all {
                        projected.replace(tgt, rep)
                    } else {
                        projected.replacen(tgt, rep, 1)
                    };
                }
                return Ok(Some((projected, old_bytes)));
            }
        }

        let single_pair = if let Some(v) = args.get("Target").filter(|v| !v.is_null()) {
            Some((v, "Replacement", true))
        } else if let Some(v) = args.get("old_string").filter(|v| !v.is_null()) {
            Some((v, "new_string", false))
        } else {
            args.get("TargetContent")
                .filter(|v| !v.is_null())
                .map(|v| (v, "ReplacementContent", false))
        };

        if let Some((tgt_val, rep_key, default_all)) = single_pair {
            let tgt = tgt_val.as_str().ok_or("edit target must be a string")?;
            if tgt.is_empty() {
                return Err("edit target string must be non-empty");
            }
            let rep = args
                .get(rep_key)
                .or_else(|| args.get("Replacement"))
                .or_else(|| args.get("new_string"))
                .and_then(Value::as_str)
                .ok_or("edit replacement must be a string")?;
            let old_bytes = old_opt.ok_or("edit target file does not exist on disk")?;
            let current_text = String::from_utf8(old_bytes.clone())
                .map_err(|_| "edit target file is not valid UTF-8")?;
            if !current_text.contains(tgt) {
                return Err("edit target string not found in current file content");
            }
            let rep_all = args
                .get("replace_all")
                .or_else(|| args.get("AllowMultiple"))
                .and_then(Value::as_bool)
                .unwrap_or(default_all);
            let projected = if rep_all {
                current_text.replace(tgt, rep)
            } else {
                current_text.replacen(tgt, rep, 1)
            };
            return Ok(Some((projected, old_bytes)));
        }
    }

    if let Some(c) = req.content.as_deref() {
        return Ok(Some((c.to_string(), old_opt.unwrap_or_default())));
    }
    Ok(None)
}

fn slice_intact_in_text(
    projected_text: &str,
    line_start: usize,
    line_end: usize,
    expected_sha256: &str,
) -> bool {
    if line_start == 0 || line_end < line_start {
        return false;
    }
    let norm = projected_text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = norm.lines().collect();
    let span = line_end - line_start + 1;
    if lines.len() < span {
        return false;
    }
    if line_end <= lines.len() {
        let same_slice = lines[line_start - 1..line_end].join("\n");
        if sha256_hex(same_slice.as_bytes()) == expected_sha256 {
            return true;
        }
    }
    for idx in 0..=(lines.len() - span) {
        let win = lines[idx..idx + span].join("\n");
        if sha256_hex(win.as_bytes()) == expected_sha256 {
            return true;
        }
    }
    false
}

fn rule_is_verified_on_disk(rule_obj: &Map<String, Value>, cwd: Option<&str>) -> bool {
    if rule_obj.get("origin").and_then(Value::as_str) == Some("pure_spec")
        || rule_obj.get("source_mode").and_then(Value::as_str) == Some("pure_spec")
        || rule_obj.get("evaporation_check").and_then(Value::as_str) == Some("skipped")
        || rule_obj.get("source_file").is_none_or(Value::is_null)
    {
        return false;
    }
    if rule_obj.get("status").and_then(Value::as_str) != Some("verified") {
        return false;
    }
    let Some(base_cwd) = cwd.map(Path::new) else {
        return false;
    };
    let Some(val_rel) = rule_obj
        .get("validator_path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Some(val_sha) = rule_obj
        .get("validator_sha256")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 64)
    else {
        return false;
    };
    let Some(test_paths) = rule_obj
        .get("test_paths")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    else {
        return false;
    };
    let val_norm = lexical_norm(val_rel);
    if val_norm.starts_with('/') || val_norm.starts_with("..") {
        return false;
    }
    let Ok(val_bytes) = read_bytes_nofollow(&base_cwd.join(&val_norm)) else {
        return false;
    };
    if sha256_hex(&val_bytes) != val_sha.to_ascii_lowercase() {
        return false;
    }
    for tp_val in test_paths {
        let Some(tp) = tp_val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let tp_norm = lexical_norm(tp);
        if tp_norm.starts_with('/') || tp_norm.starts_with("..") {
            return false;
        }
        if read_bytes_nofollow(&base_cwd.join(&tp_norm)).is_err() {
            return false;
        }
    }
    true
}

fn check_g5_rule_conservation(
    pv: &str,
    target_forms: &[String],
    projected_text: &str,
    pol: &CustomPolicy,
    cwd: Option<&str>,
) -> Option<String> {
    let ledger_path = resolve_rule_ledger_path(Some(pol), cwd)?;
    let raw = read_bytes_nofollow(&ledger_path).ok()?;
    let doc: Value = serde_json::from_slice(&raw).ok()?;
    let rules_arr = doc.get("rules").and_then(Value::as_array)?;

    for entry in rules_arr {
        let Some(r_obj) = entry.as_object() else {
            continue;
        };
        if r_obj.get("origin").and_then(Value::as_str) == Some("pure_spec")
            || r_obj.get("source_mode").and_then(Value::as_str) == Some("pure_spec")
            || r_obj.get("evaporation_check").and_then(Value::as_str) == Some("skipped")
        {
            continue;
        }
        let Some(sf) = r_obj
            .get("source_file")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let sf_forms = normalize_path_forms(sf, cwd);
        if !sf_forms.iter().any(|f| target_forms.contains(f)) {
            continue;
        }

        let rule_id = r_obj
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        let ls = r_obj.get("line_start").and_then(Value::as_u64).unwrap_or(0) as usize;
        let le = r_obj.get("line_end").and_then(Value::as_u64).unwrap_or(0) as usize;
        let src_sha = r_obj.get("source_sha256").and_then(Value::as_str).unwrap_or("");

        let intact = ls >= 1
            && le >= ls
            && src_sha.len() == 64
            && slice_intact_in_text(projected_text, ls, le, &src_sha.to_ascii_lowercase());
        if intact {
            continue;
        }

        let codifiable = r_obj.get("codifiable").and_then(Value::as_bool);
        if codifiable == Some(true) {
            if rule_is_verified_on_disk(r_obj, cwd) {
                continue;
            }
            return Some(format!(
                "[G5:RULE_EVAPORATION_BLOCKED] Conserved rule {rule_id} evaporated from {pv:?} without verified crystallization."
            ));
        } else if codifiable == Some(false)
            && r_obj.get("protected_judgment").and_then(Value::as_bool) == Some(true)
        {
            return Some(format!(
                "[G5:RULE_EVAPORATION_BLOCKED] Protected judgment clause {rule_id} evaporated from {pv:?}."
            ));
        }
    }
    None
}

fn resolve_bounce_state_file(pol: &CustomPolicy, cwd: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = pol.prompt_bounce_state_path.as_deref() {
        return Some(resolve_target_fs_path(raw, cwd));
    }
    if pol.prompt_bounce_limit.is_some() {
        let base = if let Ok(v) = env::var("VESPER_STATE_DIR") {
            if !v.trim().is_empty() {
                PathBuf::from(v)
            } else {
                PathBuf::from("/tmp/vesper-prompt-bounce")
            }
        } else if let Ok(xdg) = env::var("XDG_STATE_HOME") {
            if !xdg.trim().is_empty() {
                PathBuf::from(xdg).join("vesper")
            } else {
                PathBuf::from("/tmp/vesper-prompt-bounce")
            }
        } else if let Ok(home) = env::var("HOME") {
            PathBuf::from(home).join(".local").join("state").join("vesper")
        } else {
            PathBuf::from("/tmp/vesper-prompt-bounce")
        };
        let mut hasher = Sha256::new();
        hasher.update(cwd.unwrap_or("").as_bytes());
        let tag = hex::encode(hasher.finalize());
        return Some(base.join("prompt_bounce").join(format!("{}.json", &tag[..16])));
    }
    None
}

fn update_prompt_bounce_counter(
    state_file: Option<&Path>,
    target_key: &str,
    increment: bool,
) -> Result<usize, String> {
    let Some(sf) = state_file else {
        return Ok(if increment { 1 } else { 0 });
    };
    let mut map: serde_json::Map<String, Value> = serde_json::Map::new();
    if let Ok(meta) = fs::symlink_metadata(sf) {
        if meta.file_type().is_symlink() {
            return Err("bounce state symlink rejected".to_string());
        }
        if !meta.file_type().is_file() {
            return Err("bounce state is not a regular file".to_string());
        }
        let raw = fs::read_to_string(sf).map_err(|e| format!("bounce state unreadable: {e}"))?;
        let parsed: Value =
            serde_json::from_str(&raw).map_err(|e| format!("bounce state invalid JSON: {e}"))?;
        let Some(obj) = parsed.as_object() else {
            return Err("bounce state root must be JSON object".to_string());
        };
        if let Some(b_obj) = obj.get("bounces").and_then(Value::as_object) {
            map = b_obj.clone();
        }
    }
    let next_count = if increment {
        let prev = map
            .get(target_key)
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let updated = prev.saturating_add(1);
        map.insert(target_key.to_string(), Value::from(updated as u64));
        updated
    } else {
        map.remove(target_key);
        0
    };
    if let Some(parent) = sf.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let out_doc = serde_json::json!({
        "schema_version": "1.0",
        "bounces": Value::Object(map),
    });
    let serialized =
        serde_json::to_vec_pretty(&out_doc).map_err(|e| format!("bounce serialize error: {e}"))?;
    vesper_core::fs_safe::atomic_write_0600(sf, &serialized)
        .map_err(|e| format!("bounce state write error: {e}"))?;
    Ok(next_count)
}

fn format_g5_denial_with_bounce(
    underlying: String,
    pv: &str,
    pol: &CustomPolicy,
    state_file: Option<&Path>,
    target_key: &str,
) -> String {
    let limit = pol.prompt_bounce_limit.unwrap_or(2);
    match update_prompt_bounce_counter(state_file, target_key, true) {
        Ok(count) if count > limit => format!(
            "[G5:PROMPT_BOUNCE_BREAKER] Circuit breaker COOLDOWN_DEFER after {count} consecutive denials (limit={limit}) on {pv:?}: {underlying}"
        ),
        Ok(_) => underlying,
        Err(err) => format!(
            "[G5:PROMPT_BOUNCE_BREAKER] Circuit breaker COOLDOWN_DEFER due to bounce state integrity error ({err}) on {pv:?}: {underlying}"
        ),
    }
}

fn evaluate_g5_prompt_budget(
    req: &HookRequest,
    pol: &CustomPolicy,
    cwd: Option<&str>,
) -> Option<String> {
    let state_file = resolve_bounce_state_file(pol, cwd);
    for pv in &req.path_values {
        let forms = normalize_path_forms(pv, cwd);
        let base_low = pv.rsplit(['/', '\\']).next().unwrap_or(pv).to_ascii_lowercase();
        let budget = forms
            .iter()
            .find_map(|f| pol.prompt_budgets.get(f).copied())
            .or_else(|| pol.prompt_budgets.get(&base_low).copied());
        if let Some(b) = budget {
            let fs_path = resolve_target_fs_path(pv, cwd);
            let target_key = fs_path.to_string_lossy().to_ascii_lowercase();
            let (new_text, old_bytes_vec) = match project_write_buffer_for_path(req, &fs_path) {
                Ok(Some(pair)) => pair,
                Ok(None) => continue,
                Err(err_msg) => {
                    let msg = format!(
                        "[G5:PROMPT_BUDGET_EXCEEDED] Target {pv:?} edit projection failed ({err_msg})."
                    );
                    return Some(format_g5_denial_with_bounce(
                        msg,
                        pv,
                        pol,
                        state_file.as_deref(),
                        &target_key,
                    ));
                }
            };
            let new_bytes = new_text.len();
            let same = old_bytes_vec == new_text.as_bytes();
            if same {
                continue;
            }
            let (allowed, verdict) = evaluate_ratchet_cell(
                old_bytes_vec.len(),
                new_bytes,
                b,
                same,
                pol.allow_flat_rewrite,
            );
            if !allowed {
                let msg = format!(
                    "[G5:PROMPT_BUDGET_EXCEEDED] Target {pv:?} ({new_bytes} B) violates prompt budget ({b} B, verdict={verdict:?})."
                );
                return Some(format_g5_denial_with_bounce(
                    msg,
                    pv,
                    pol,
                    state_file.as_deref(),
                    &target_key,
                ));
            }
            if let Some(evap_reason) = check_g5_rule_conservation(pv, &forms, &new_text, pol, cwd) {
                return Some(format_g5_denial_with_bounce(
                    evap_reason,
                    pv,
                    pol,
                    state_file.as_deref(),
                    &target_key,
                ));
            }
            let _ = update_prompt_bounce_counter(state_file.as_deref(), &target_key, false);
        }
    }
    None
}

// ============================================================================
// G8 Zero-ACE Declarative `PolicyIR` Evaluator (`HG-064`)
// ============================================================================

use crate::lookaround::{
    compile_g8_pattern, extract_shell_command_clauses, CompileStatusKind, CompiledG8Pattern,
    LookaroundRewrite, PatternCompileError,
};

#[derive(Debug)]
struct VerifiedG8Rule {
    rule_id: String,
    kind: String,
    params: Value,
    ir_sha256: String,
    origin: String,
    compiled_patterns: Vec<CompiledG8Pattern>,
    compiled_excepts: Vec<CompiledG8Pattern>,
    has_compound_shell_op: bool,
    compile_error: Option<PatternCompileError>,
}

#[derive(Debug, Clone)]
pub struct RuleIrCompileInspection {
    pub status: CompileStatusKind,
    pub error: Option<PatternCompileError>,
    pub suggested_rewrite: Option<LookaroundRewrite>,
}

pub fn canonical_json_sha256(val: &Value) -> String {
    let mut buf = Vec::with_capacity(256);
    write_canonical_json(val, &mut buf);
    let mut hasher = Sha256::new();
    hasher.update(&buf);
    hex::encode(hasher.finalize())
}

fn write_canonical_json(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            // serde_json::to_writer serializes UTF-8 strings compactly without escaping non-ASCII (`ensure_ascii=False`).
            let _ = serde_json::to_writer(&mut *out, s);
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push(b'{');
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let _ = serde_json::to_writer(&mut *out, k);
                out.push(b':');
                write_canonical_json(&map[*k], out);
            }
            out.push(b'}');
        }
    }
}

pub fn resolve_rule_ledger_path(policy: Option<&CustomPolicy>, cwd: Option<&str>) -> Option<PathBuf> {
    if let Some(pol) = policy {
        if let Some(rlp) = &pol.rule_ledger_path {
            let cand = resolve_target_fs_path(rlp, cwd);
            if fs::symlink_metadata(&cand).is_ok() {
                return Some(cand);
            }
            return None;
        }
    }
    if let Ok(env_p) = env::var("VESPER_RULE_LEDGER_PATH") {
        if !env_p.trim().is_empty() {
            return Some(resolve_target_fs_path(env_p.trim(), cwd));
        }
    }
    if let Some(c) = cwd {
        let cand = Path::new(c).join(".vesper").join("rule_ledger.json");
        if fs::symlink_metadata(&cand).is_ok() {
            return Some(cand);
        }
    }
    if let Some(hv) = resolve_guard_home_vesper_dir() {
        let home_cand = hv.join("rule_ledger.json");
        if fs::symlink_metadata(&home_cand).is_ok() {
            return Some(home_cand);
        }
    }
    None
}

fn validate_g8_ir_structure(kind: &str, params_obj: &Map<String, Value>) -> Result<(), &'static str> {
    if let Some(exc) = params_obj.get("except_patterns") {
        let arr = exc
            .as_array()
            .ok_or("except_patterns must be an array of strings")?;
        if !arr
            .iter()
            .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
        {
            return Err("except_patterns items must be non-empty strings");
        }
    }
    match kind {
        "require_file_exists" => Ok(()),
        "forbid_path" => {
            let arr = params_obj
                .get("paths")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
                .ok_or("forbid_path requires non-empty paths array")?;
            if !arr.iter().all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())) {
                return Err("forbid_path paths must be non-empty strings");
            }
            Ok(())
        }
        "forbid_command_pattern" => {
            let arr = params_obj
                .get("patterns")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
                .ok_or("forbid_command_pattern requires non-empty patterns array")?;
            if !arr.iter().all(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
                return Err("forbid_command_pattern patterns must be non-empty strings");
            }
            Ok(())
        }
        "max_file_bytes" => {
            let mb = params_obj
                .get("max_bytes")
                .and_then(Value::as_u64)
                .ok_or("max_file_bytes requires integer max_bytes")?;
            if mb == 0 {
                return Err("max_bytes must be positive");
            }
            Ok(())
        }
        "forbid_regex_in_files" => {
            let arr = params_obj
                .get("patterns")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
                .ok_or("forbid_regex_in_files requires non-empty patterns array")?;
            if !arr.iter().all(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
                return Err("forbid_regex_in_files patterns must be non-empty strings");
            }
            if let Some(ig) = params_obj.get("include_globs") {
                let g_arr = ig.as_array().ok_or("include_globs must be an array")?;
                if !g_arr.iter().all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())) {
                    return Err("include_globs items must be non-empty strings");
                }
            }
            Ok(())
        }
        "require_json_keys" => {
            let arr = params_obj
                .get("required_keys")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
                .ok_or("require_json_keys requires non-empty required_keys array")?;
            if !arr.iter().all(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
                return Err("required_keys items must be non-empty strings");
            }
            Ok(())
        }
        _ => Err("unknown kind"),
    }
}

fn is_regex_styled_path_pattern(s: &str) -> bool {
    s.starts_with('^')
        || s.ends_with('$')
        || s.contains("(?")
        || s.contains("\\s")
        || s.contains("\\d")
        || s.contains("\\b")
        || (s.contains('(') && s.contains(')'))
        || (s.contains('[') && s.contains(']'))
}

fn compile_rule_regex_set(
    kind: &str,
    params_obj: &Map<String, Value>,
) -> (
    Vec<CompiledG8Pattern>,
    Vec<CompiledG8Pattern>,
    RuleIrCompileInspection,
) {
    let icase = kind != "forbid_regex_in_files";
    let mut compiled_pats = Vec::new();
    let mut compiled_excs = Vec::new();
    let mut overall = CompileStatusKind::Ok;
    let mut agg_rewrite = LookaroundRewrite::default();
    let mut has_rewrite = false;
    let mut can_rewrite_all = true;

    let pat_list: Vec<&str> = match kind {
        "forbid_command_pattern" | "forbid_regex_in_files" => params_obj
            .get("patterns")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default(),
        "forbid_path" => params_obj
            .get("paths")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter(|s| is_regex_styled_path_pattern(s))
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    if let Some(existing_excs) = params_obj.get("except_patterns").and_then(Value::as_array) {
        for raw_e in existing_excs.iter().filter_map(Value::as_str) {
            agg_rewrite.except_patterns.push(raw_e.to_string());
        }
    }

    for raw_p in pat_list {
        match compile_g8_pattern(raw_p, icase) {
            Ok((cp, st, rw_opt)) => {
                compiled_pats.push(cp);
                if st == CompileStatusKind::LoweredLookaround {
                    overall = CompileStatusKind::LoweredLookaround;
                    has_rewrite = true;
                    if let Some(rw) = rw_opt {
                        for np in rw.patterns {
                            if !agg_rewrite.patterns.contains(&np) {
                                agg_rewrite.patterns.push(np);
                            }
                        }
                        for ne in rw.except_patterns {
                            if !agg_rewrite.except_patterns.contains(&ne) {
                                agg_rewrite.except_patterns.push(ne);
                            }
                        }
                    } else {
                        can_rewrite_all = false;
                    }
                } else if !agg_rewrite.patterns.iter().any(|x| x == raw_p) {
                    agg_rewrite.patterns.push(raw_p.to_string());
                }
            }
            Err(err) => {
                return (
                    Vec::new(),
                    Vec::new(),
                    RuleIrCompileInspection {
                        status: CompileStatusKind::InvalidRegex,
                        error: Some(err),
                        suggested_rewrite: None,
                    },
                );
            }
        }
    }

    if let Some(exc_arr) = params_obj.get("except_patterns").and_then(Value::as_array) {
        for raw_e in exc_arr.iter().filter_map(Value::as_str) {
            if kind == "forbid_path" && !is_regex_styled_path_pattern(raw_e) {
                continue;
            }
            match compile_g8_pattern(raw_e, icase) {
                Ok((cp, st, _)) => {
                    compiled_excs.push(cp);
                    if st == CompileStatusKind::LoweredLookaround
                        && overall == CompileStatusKind::Ok
                    {
                        overall = CompileStatusKind::LoweredLookaround;
                        can_rewrite_all = false;
                    }
                }
                Err(err) => {
                    return (
                        Vec::new(),
                        Vec::new(),
                        RuleIrCompileInspection {
                            status: CompileStatusKind::InvalidRegex,
                            error: Some(err),
                            suggested_rewrite: None,
                        },
                    );
                }
            }
        }
    }

    let suggested_rewrite = if has_rewrite && can_rewrite_all && !agg_rewrite.patterns.is_empty() {
        Some(agg_rewrite)
    } else {
        None
    };

    (
        compiled_pats,
        compiled_excs,
        RuleIrCompileInspection {
            status: overall,
            error: None,
            suggested_rewrite,
        },
    )
}

/// Inspects a G8 rule IR (`kind` + `params`) and returns its compile status, exact syntax offset on
/// error, and lookaround-free rewrite suggestion when Python lookaround is detected.
pub fn inspect_rule_ir_compile(
    kind: &str,
    params_obj: &Map<String, Value>,
) -> RuleIrCompileInspection {
    if let Err(msg) = validate_g8_ir_structure(kind, params_obj) {
        return RuleIrCompileInspection {
            status: CompileStatusKind::InvalidRegex,
            error: Some(PatternCompileError {
                reason: msg.to_string(),
                offset: 0,
            }),
            suggested_rewrite: None,
        };
    }
    let (_, _, insp) = compile_rule_regex_set(kind, params_obj);
    insp
}

fn rule_domain_for_kind(kind: &str) -> &'static str {
    match kind {
        "forbid_command_pattern" => "command",
        _ => "path_write",
    }
}

fn format_g8_rule_compile_error(rule_id: &str, domain: &str, reason: &str) -> String {
    let clean_reason = reason.replace('"', "'");
    format!(
        "[G8:RULE_COMPILE_ERROR] rule={rule_id} domain={domain} detail=\"verified rule pattern failed compilation ({clean_reason}); blocked fail-closed in {domain} domain\" fix=\"vesper rules verify --fix\" or \"vesper rules demote --rule-id {rule_id}\""
    )
}

pub fn is_vesper_self_heal_command(cmd: &str) -> bool {
    let t = cmd.trim();
    if t.is_empty()
        || t.bytes().any(|b| {
            matches!(
                b,
                b';' | b'|' | b'&' | b'`' | b'$' | b'>' | b'<' | b'\n' | b'\r' | b'(' | b')'
            )
        })
    {
        return false;
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    let Some(first) = words.first().copied() else {
        return false;
    };
    if first.contains("..") {
        return false;
    }
    let exe = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    if exe != "vesper" {
        return false;
    }
    let mut idx = 1usize;
    while idx < words.len() {
        let w = words[idx];
        if w == "--state-dir" {
            idx += 2;
        } else if w.starts_with("--state-dir=") || w == "--json" {
            idx += 1;
        } else {
            break;
        }
    }
    match words.get(idx).copied() {
        Some("doctor" | "status") => true,
        Some("rules") => match words.get(idx + 1).copied() {
            None => true,
            Some(sub) if sub.starts_with('-') => true,
            Some("verify" | "demote" | "list" | "show" | "report" | "scan" | "gate") => true,
            _ => false,
        },
        _ => false,
    }
}

fn load_verified_g8_rules(ledger_path: &Path) -> Result<Vec<VerifiedG8Rule>, String> {
    let raw = read_bytes_nofollow(ledger_path).map_err(|e| {
        format!(
            "[G8:INTEGRITY_DRIFT] rule=<ledger> detail={e} fix=vesper rules verify"
        )
    })?;
    if raw.len() > 2 * 1024 * 1024 {
        return Err("[G8:INTEGRITY_DRIFT] rule=<ledger> detail=ledger exceeds 2MiB fix=vesper rules verify".to_string());
    }
    let doc: Value = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "[G8:INTEGRITY_DRIFT] rule=<ledger> detail=corrupt JSON ({e}) fix=vesper rules verify"
        )
    })?;
    let Some(obj) = doc.as_object() else {
        return Err("[G8:INTEGRITY_DRIFT] rule=<ledger> detail=root must be object fix=vesper rules verify".to_string());
    };
    if obj.get("schema_version").and_then(Value::as_str) != Some("1.0") {
        return Err("[G8:INTEGRITY_DRIFT] rule=<ledger> detail=invalid schema_version fix=vesper rules verify".to_string());
    }
    let Some(rules_val) = obj.get("rules") else {
        return Err("[G8:INTEGRITY_DRIFT] rule=<ledger> detail=missing rules list fix=vesper rules verify".to_string());
    };
    let Some(rules_arr) = rules_val.as_array() else {
        return Err("[G8:INTEGRITY_DRIFT] rule=<ledger> detail=missing rules list fix=vesper rules verify".to_string());
    };
    if let Some(ledger_sha) = obj.get("ledger_sha256").and_then(Value::as_str) {
        let actual_lsha = canonical_json_sha256(rules_val);
        if ledger_sha != actual_lsha {
            return Err("[G8:INTEGRITY_DRIFT] rule=<ledger> detail=ledger_sha256 mismatch fix=vesper rules verify".to_string());
        }
    }

    let mut out = Vec::new();
    for (idx, entry) in rules_arr.iter().enumerate() {
        let Some(e_obj) = entry.as_object() else {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule=<index:{idx}> detail=entry must be object fix=vesper rules verify"
            ));
        };
        if e_obj.get("codifiable").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        if e_obj.get("status").and_then(Value::as_str) != Some("verified") {
            continue;
        }
        let rule_id = e_obj
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or("<rule>")
            .to_string();
        let Some(ir_val) = e_obj.get("ir") else {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=missing ir object fix=vesper rules verify"
            ));
        };
        let Some(ir_obj) = ir_val.as_object() else {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=ir must be object fix=vesper rules verify"
            ));
        };
        if ir_obj.get("schema_version").and_then(Value::as_str) != Some("1.0") {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=unsupported ir schema_version fix=vesper rules verify"
            ));
        }
        let Some(kind) = ir_obj.get("kind").and_then(Value::as_str) else {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=missing ir kind fix=vesper rules verify"
            ));
        };
        if !matches!(
            kind,
            "forbid_path"
                | "forbid_command_pattern"
                | "require_file_exists"
                | "max_file_bytes"
                | "forbid_regex_in_files"
                | "require_json_keys"
        ) {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=unknown ir kind {kind:?} fix=vesper rules verify"
            ));
        }
        let Some(recorded_sha) = e_obj.get("ir_sha256").and_then(Value::as_str) else {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=missing ir_sha256 fix=vesper rules verify"
            ));
        };
        if recorded_sha.len() != 64
            || !recorded_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=invalid ir_sha256 hex format fix=vesper rules verify"
            ));
        }
        let actual_sha = canonical_json_sha256(ir_val);
        if recorded_sha != actual_sha {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=ir_sha256 mismatch fix=vesper rules verify"
            ));
        }
        let Some(params) = ir_obj.get("params") else {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=missing params fix=vesper rules verify"
            ));
        };
        let Some(params_obj) = params.as_object() else {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail=params must be object fix=vesper rules verify"
            ));
        };
        if let Err(p_err) = validate_g8_ir_structure(kind, params_obj) {
            return Err(format!(
                "[G8:INTEGRITY_DRIFT] rule={rule_id} detail={p_err} fix=vesper rules verify"
            ));
        }
        let (compiled_patterns, compiled_excepts, insp) = compile_rule_regex_set(kind, params_obj);
        let has_compound_shell_op = params_obj
            .get("patterns")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().filter_map(Value::as_str).any(|p| {
                    p.contains("\\|")
                        || p.contains(';')
                        || p.contains('&')
                        || p.contains('\n')
                })
            });
        let origin = if e_obj.get("origin").and_then(Value::as_str) == Some("pure_spec") {
            "pure_spec".to_string()
        } else {
            "clause".to_string()
        };
        out.push(VerifiedG8Rule {
            rule_id,
            kind: kind.to_string(),
            params: params.clone(),
            ir_sha256: recorded_sha.to_string(),
            origin,
            compiled_patterns,
            compiled_excepts,
            has_compound_shell_op,
            compile_error: insp.error,
        });
    }
    Ok(out)
}

fn command_violates_compiled_rule(rule: &VerifiedG8Rule, cmd_text: &str) -> bool {
    let matches_violation = |sample: &str| -> bool {
        rule.compiled_patterns.iter().any(|p| p.is_match(sample))
            && !rule.compiled_excepts.iter().any(|e| e.is_match(sample))
    };
    let clauses = extract_shell_command_clauses(cmd_text);
    for cl in &clauses {
        if matches_violation(cl) {
            return true;
        }
    }
    if clauses.len() <= 1 || rule.has_compound_shell_op {
        if matches_violation(cmd_text) {
            return true;
        }
    }
    false
}

/// Evaluates G8 `forbid_command_pattern` rules against a shim-normalized basename command line.
pub fn evaluate_g8_command_patterns_for_shim(
    base_cmd: &str,
    cwd: Option<&str>,
) -> Option<String> {
    if is_vesper_self_heal_command(base_cmd) {
        return None;
    }
    let dummy_req = HookRequest {
        host: HostProtocol::Generic,
        event: HookEventKind::PreToolUse,
        tool_name: Some("Bash".to_string()),
        command_key: Some("command".to_string()),
        command: Some(base_cmd.to_string()),
        target_path: None,
        path_values: Vec::new(),
        content: None,
        model_param: None,
        original_tool_input: None,
        cwd: cwd.map(str::to_owned),
        run_mode: None,
        unattended: Some(true),
        actor_role: None,
        protected_paths_file: None,
        stop_hook_active: false,
        assistant_message: None,
        termination_reason: None,
        execution_num: None,
    };
    let (policy_opt, _) = load_custom_policy(&dummy_req, cwd);
    let ledger_path = resolve_rule_ledger_path(policy_opt.as_ref(), cwd)?;
    let rules = match load_verified_g8_rules(&ledger_path) {
        Ok(r) => r,
        Err(drift) => return Some(drift),
    };
    for rule in &rules {
        if rule.kind != "forbid_command_pattern" {
            continue;
        }
        if let Some(err) = &rule.compile_error {
            return Some(format_g8_rule_compile_error(
                &rule.rule_id,
                "command",
                &err.reason,
            ));
        }
        if command_violates_compiled_rule(rule, base_cmd) {
            let preview: String = base_cmd.replace(['\n', '\r'], " ").chars().take(80).collect();
            let sha8 = &rule.ir_sha256[..rule.ir_sha256.len().min(8)];
            return Some(format!(
                "[G8:CRYSTALLIZED_RULE_VIOLATION] rule={} kind={} target={} ir={} origin={} hint=vesper rules show {}",
                rule.rule_id,
                rule.kind,
                if preview.trim().is_empty() { "<command>" } else { preview.trim() },
                sha8,
                rule.origin,
                rule.rule_id
            ));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn evaluate_g8_gate(
    _tool_canon: &str,
    req: &HookRequest,
    is_shell: bool,
    is_write_tool: bool,
    is_delete_tool: bool,
    cwd: Option<&str>,
    policy: Option<&CustomPolicy>,
    shell_wr: &[String],
    shell_del: &[String],
    shell_dir_p: &[String],
) -> Option<String> {
    let self_heal_cmd = is_shell
        && req
            .command
            .as_deref()
            .is_some_and(is_vesper_self_heal_command);
    if self_heal_cmd {
        return None;
    }

    let ledger_path = resolve_rule_ledger_path(policy, cwd)?;
    let rules = match load_verified_g8_rules(&ledger_path) {
        Ok(r) => r,
        Err(drift_err) => {
            let mutating = is_write_tool
                || is_delete_tool
                || !shell_wr.is_empty()
                || !shell_del.is_empty()
                || !shell_dir_p.is_empty()
                || !is_simple_readonly_shell(req.command.as_deref().unwrap_or(""));
            return if mutating { Some(drift_err) } else { None };
        }
    };
    if rules.is_empty() {
        return None;
    }

    let mut all_wr: Vec<String> = Vec::new();
    let mut all_del: Vec<String> = Vec::new();
    if is_write_tool {
        all_wr.extend(req.path_values.iter().cloned());
    } else if is_delete_tool {
        all_del.extend(req.path_values.iter().cloned());
    }
    all_wr.extend(shell_wr.iter().cloned());
    all_wr.extend(shell_dir_p.iter().cloned());
    all_del.extend(shell_del.iter().cloned());

    let is_path_mutation_domain = is_write_tool
        || is_delete_tool
        || !all_wr.is_empty()
        || !all_del.is_empty()
        || !shell_dir_p.is_empty();

    let fmt_violation = |r: &VerifiedG8Rule, tgt: &str| -> String {
        let clean = tgt.replace(['\n', '\r'], " ");
        let clean = clean.trim();
        let sha8 = &r.ir_sha256[..r.ir_sha256.len().min(8)];
        format!(
            "[G8:CRYSTALLIZED_RULE_VIOLATION] rule={} kind={} target={} ir={} origin={} hint=vesper rules show {}",
            r.rule_id,
            r.kind,
            if clean.is_empty() { "<command>" } else { clean },
            sha8,
            r.origin,
            r.rule_id
        )
    };

    for rule in &rules {
        if let Some(err) = &rule.compile_error {
            let domain = rule_domain_for_kind(&rule.kind);
            if (domain == "command" && is_shell)
                || (domain == "path_write" && is_path_mutation_domain)
            {
                return Some(format_g8_rule_compile_error(
                    &rule.rule_id,
                    domain,
                    &err.reason,
                ));
            }
            continue;
        }

        match rule.kind.as_str() {
            "require_file_exists" => continue,
            "forbid_command_pattern" => {
                if is_shell {
                    if let Some(cmd_text) = req.command.as_deref() {
                        if command_violates_compiled_rule(rule, cmd_text) {
                            let preview: String = cmd_text.chars().take(80).collect();
                            return Some(fmt_violation(rule, &preview));
                        }
                    }
                }
            }
            "forbid_path" => {
                let Some(pats_arr) = rule.params.get("paths").and_then(Value::as_array) else {
                    continue;
                };
                let pats: Vec<&str> = pats_arr.iter().filter_map(Value::as_str).collect();
                let exc_pats: Vec<&str> = rule
                    .params
                    .get("except_patterns")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let ops = rule.params.get("operations").and_then(Value::as_array);
                let chk_wr = ops.is_none_or(|a| a.iter().any(|v| v.as_str() == Some("write")));
                let chk_del = ops.is_none_or(|a| a.iter().any(|v| v.as_str() == Some("delete")));

                let is_path_exempt = |tgt: &str| -> bool {
                    if exc_pats.is_empty() && rule.compiled_excepts.is_empty() {
                        return false;
                    }
                    if !exc_pats.is_empty()
                        && (g8_path_matches(tgt, &exc_pats, cwd)
                            || g8_glob_matches(tgt, &exc_pats, cwd))
                    {
                        return true;
                    }
                    if !rule.compiled_excepts.is_empty() {
                        let forms = normalize_path_forms(tgt, cwd);
                        if forms
                            .iter()
                            .any(|f| rule.compiled_excepts.iter().any(|rx| rx.is_match(f)))
                        {
                            return true;
                        }
                    }
                    false
                };

                let matches_forbid_path = |tgt: &str, check_dir_encompass: bool| -> bool {
                    if is_path_exempt(tgt) {
                        return false;
                    }
                    if g8_path_matches(tgt, &pats, cwd)
                        || g8_glob_matches(tgt, &pats, cwd)
                        || (check_dir_encompass && g8_dir_encompasses_pat(tgt, &pats, cwd))
                    {
                        return true;
                    }
                    if !rule.compiled_patterns.is_empty() {
                        let forms = normalize_path_forms(tgt, cwd);
                        if forms
                            .iter()
                            .any(|f| rule.compiled_patterns.iter().any(|rx| rx.is_match(f)))
                        {
                            return true;
                        }
                    }
                    false
                };

                if chk_del {
                    for tgt in &all_del {
                        if matches_forbid_path(tgt, true) {
                            return Some(fmt_violation(rule, tgt));
                        }
                    }
                }
                if chk_wr {
                    for tgt in &all_wr {
                        if matches_forbid_path(tgt, shell_dir_p.contains(tgt)) {
                            return Some(fmt_violation(rule, tgt));
                        }
                    }
                }
            }
            "max_file_bytes" => {
                if is_write_tool {
                    if let Some(max_b) = rule.params.get("max_bytes").and_then(Value::as_u64) {
                        let pats_v: Vec<&str> = rule
                            .params
                            .get("paths")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).collect())
                            .unwrap_or_else(|| vec!["AGENTS.md"]);
                        for pv in &req.path_values {
                            if g8_path_matches(pv, &pats_v, cwd) {
                                let fs_path = resolve_target_fs_path(pv, cwd);
                                match project_write_buffer_for_path(req, &fs_path) {
                                    Ok(Some((content, _))) if (content.len() as u64) > max_b => {
                                        return Some(fmt_violation(rule, pv));
                                    }
                                    Err(_) => return Some(fmt_violation(rule, pv)),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            "forbid_regex_in_files" => {
                if is_write_tool {
                    let inc_globs: Vec<&str> = rule
                        .params
                        .get("include_globs")
                        .or_else(|| rule.params.get("paths"))
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let exc_globs: Vec<&str> = rule
                        .params
                        .get("exclude_globs")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();

                    for pv in &req.path_values {
                        if !inc_globs.is_empty() && !g8_glob_matches(pv, &inc_globs, cwd) {
                            continue;
                        }
                        if !exc_globs.is_empty() && g8_glob_matches(pv, &exc_globs, cwd) {
                            continue;
                        }
                        let fs_path = resolve_target_fs_path(pv, cwd);
                        let content = match project_write_buffer_for_path(req, &fs_path) {
                            Ok(Some((c, _))) => c,
                            Ok(None) => continue,
                            Err(_) => return Some(fmt_violation(rule, pv)),
                        };
                        let hit = rule.compiled_patterns.iter().any(|rx| rx.is_match(&content))
                            && !rule.compiled_excepts.iter().any(|ex| ex.is_match(&content));
                        if hit {
                            return Some(fmt_violation(rule, pv));
                        }
                    }
                }
            }
            "require_json_keys" => {
                if is_write_tool {
                    if let Some(req_keys) = rule.params.get("required_keys").and_then(Value::as_array) {
                        let req_file = rule
                            .params
                            .get("file")
                            .and_then(Value::as_str)
                            .unwrap_or("config.json");
                        for pv in &req.path_values {
                            if g8_path_matches(pv, &[req_file], cwd) {
                                let fs_path = resolve_target_fs_path(pv, cwd);
                                let content = match project_write_buffer_for_path(req, &fs_path) {
                                    Ok(Some((c, _))) => c,
                                    Ok(None) => continue,
                                    Err(_) => return Some(fmt_violation(rule, pv)),
                                };
                                let ok = serde_json::from_str::<Value>(&content)
                                    .ok()
                                    .and_then(|v| {
                                        let o = v.as_object()?;
                                        Some(
                                            req_keys
                                                .iter()
                                                .filter_map(Value::as_str)
                                                .all(|k| o.contains_key(k)),
                                        )
                                    })
                                    .unwrap_or(false);
                                if !ok {
                                    return Some(fmt_violation(rule, pv));
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn g8_glob_matches(raw_target: &str, globs: &[&str], cwd: Option<&str>) -> bool {
    let forms = normalize_path_forms(raw_target, cwd);
    // Prefer workspace-relative path forms for glob matching so `/tmp/.../ws/docs/notes.md`
    // is tested as `docs/notes.md` against `src/*.py`.
    let rel_forms: Vec<&String> = forms.iter().filter(|f| !f.starts_with('/')).collect();
    let check_set: Vec<&str> = if rel_forms.is_empty() {
        forms.iter().map(String::as_str).collect()
    } else {
        rel_forms.into_iter().map(String::as_str).collect()
    };

    for raw_g in globs {
        let g = strip_dot_slash(&raw_g.replace('\\', "/")).to_ascii_lowercase();
        if g.is_empty() {
            continue;
        }
        if g == "**/*" || g == "*" {
            return true;
        }
        let alt = g.strip_prefix("**/");
        let collapsed = if g.contains("/**/") {
            Some(g.replace("/**/", "/"))
        } else {
            None
        };
        for f in &check_set {
            if wildcard_match(&g, f)
                || alt.is_some_and(|sub_g| wildcard_match(sub_g, f))
                || collapsed.as_deref().is_some_and(|cg| wildcard_match(cg, f))
            {
                return true;
            }
        }
    }
    false
}

fn g8_dir_encompasses_pat(raw_dir: &str, pats: &[&str], cwd: Option<&str>) -> bool {
    let d_forms = normalize_path_forms(raw_dir, cwd);
    for raw_pat in pats {
        for pf in normalize_path_forms(raw_pat, cwd) {
            for df in &d_forms {
                if df == "." || (!df.is_empty() && pf.starts_with(&format!("{}/", df.trim_end_matches('/')))) {
                    return true;
                }
            }
        }
    }
    false
}

fn g8_path_matches(raw_target: &str, pats: &[&str], cwd: Option<&str>) -> bool {
    let forms = normalize_path_forms(raw_target, cwd);
    for raw_pat in pats {
        let p = strip_dot_slash(&raw_pat.replace('\\', "/")).to_ascii_lowercase();
        let clean = p.trim_end_matches('/');
        if clean.is_empty() {
            continue;
        }
        for pf in normalize_path_forms(raw_pat, cwd) {
            let pf_clean = pf.trim_end_matches('/');
            if !pf_clean.is_empty()
                && forms
                    .iter()
                    .any(|f| f == pf_clean || f.starts_with(&format!("{pf_clean}/")))
            {
                return true;
            }
        }
        for f in &forms {
            if f == clean
                || f.starts_with(&format!("{clean}/"))
                || wildcard_match(&p, f)
                || (!clean.contains('/') && f.rsplit('/').next().unwrap_or(f) == clean)
            {
                return true;
            }
        }
    }
    false
}

fn is_simple_readonly_shell(cmd: &str) -> bool {
    let t = cmd.trim();
    if t.is_empty()
        || t.bytes().any(|b| {
            matches!(
                b,
                b';' | b'|' | b'&' | b'`' | b'$' | b'>' | b'<' | b'\n' | b'\r' | b'(' | b')'
            )
        })
    {
        return false;
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    match words.first().copied() {
        Some("git") => words
            .get(1)
            .is_some_and(|s| matches!(*s, "status" | "diff" | "log" | "show" | "rev-parse" | "ls-files")),
        Some("vesper") => match words.get(1).copied() {
            Some("status" | "doctor") => true,
            Some("rules") => words.get(2).is_some_and(|s| matches!(*s, "verify" | "show" | "list")),
            _ => false,
        },
        Some("ls" | "cat" | "head" | "tail" | "wc" | "pwd" | "stat" | "which" | "uname") => true,
        _ => false,
    }
}

// ============================================================================
// G7 Escalation Triage Firewall (`HG-060..063`)
// ============================================================================

const G7_ROUTINE_SIGNALS: &[(&str, &[&str])] = &[
    (
        "schema_compat",
        &[
            "schema\u{517c}\u{5bb9}",
            "schema \u{517c}\u{5bb9}",
            "\u{5217}\u{540d}\u{517c}\u{5bb9}",
            "\u{5b57}\u{6bb5}\u{517c}\u{5bb9}",
            "\u{5217}\u{540d}\u{6620}\u{5c04}",
            "\u{5b57}\u{6bb5}\u{6620}\u{5c04}",
            "schema drift",
            "column alias",
            "column rename",
            "schema compatibility",
            "backward compatible column",
        ],
    ),
    (
        "offline_backfill",
        &[
            "\u{79bb}\u{7ebf}\u{56de}\u{586b}",
            "\u{8865}\u{5e93}",
            "\u{5386}\u{53f2}\u{8865}\u{5f55}",
            "\u{6570}\u{636e}\u{8865}\u{9f50}",
            "\u{589e}\u{91cf}\u{56de}\u{586b}",
            "offline backfill",
            "backfill job",
            "re-index offline",
        ],
    ),
    (
        "routine_check_upgrade",
        &[
            "\u{5e38}\u{89c4}\u{68c0}\u{67e5}\u{5347}\u{7ea7}",
            "\u{5de1}\u{68c0}\u{5347}\u{7ea7}",
            "\u{5de1}\u{68c0}\u{89c4}\u{5219}\u{5fae}\u{8c03}",
            "\u{544a}\u{8b66}\u{964d}\u{566a}",
            "lint \u{89c4}\u{5219}\u{5fae}\u{8c03}",
            "routine check upgrade",
            "linter upgrade",
            "healthcheck tweak",
        ],
    ),
    (
        "clean_state_retry",
        &[
            "\u{4f8b}\u{884c}\u{91cd}\u{8bd5}",
            "\u{5e72}\u{51c0}\u{6001}\u{91cd}\u{8bd5}",
            "\u{5df2}\u{9a8c}\u{8bc1}\u{5e72}\u{51c0}\u{6001}",
            "\u{5e42}\u{7b49}\u{91cd}\u{8bd5}",
            "\u{65ad}\u{70b9}\u{7eed}\u{8dd1}",
            "\u{5b9a}\u{65f6}\u{4efb}\u{52a1}\u{91cd}\u{8bd5}",
            "clean state retry",
            "idempotent retry",
            "routine retry",
        ],
    ),
    (
        "minor_tool_upgrade",
        &[
            "\u{5de5}\u{5177}\u{5c0f}\u{7248}\u{672c}\u{5347}\u{7ea7}",
            "\u{4f9d}\u{8d56}\u{5c0f}\u{7248}\u{672c}\u{5347}\u{7ea7}",
            "\u{5c0f}\u{7248}\u{672c}\u{5347}\u{7ea7}",
            "\u{8865}\u{4e01}\u{7248}\u{672c}\u{5347}\u{7ea7}",
            "minor upgrade",
            "patch version bump",
            "minor tool bump",
        ],
    ),
    (
        "cache_conn_troubleshoot",
        &[
            "\u{7f13}\u{5b58}\u{6e05}\u{7406}",
            "\u{7f13}\u{5b58}\u{5237}\u{65b0}",
            "\u{8fde}\u{63a5}\u{6392}\u{969c}",
            "\u{8fde}\u{63a5}\u{6c60}\u{91cd}\u{8bd5}",
            "\u{7f51}\u{7edc}\u{6296}\u{52a8}\u{6062}\u{590d}",
            "\u{4e34}\u{65f6}\u{9501}\u{6e05}\u{7406}",
            "cache refresh",
            "cache clear",
            "connection pool reset",
            "transient connection retry",
        ],
    ),
];

const G7_REDLINE_ACTION_SIGNALS: &[(&str, &[&str])] = &[
    (
        "RED-1",
        &[
            "\u{4ed8}\u{6b3e}",
            "\u{652f}\u{4ed8}",
            "\u{6253}\u{6b3e}",
            "\u{6263}\u{6b3e}",
            "\u{7eed}\u{8d39}",
            "\u{4e0b}\u{5355}",
            "\u{91c7}\u{8d2d}",
            "\u{5145}\u{503c}",
            "\u{8d26}\u{5355}",
            "\u{4ed8}\u{8d39}\u{5957}\u{9910}",
            "\u{7b2c}\u{4e09}\u{65b9}\u{6388}\u{6743}",
            "oauth",
            "billing",
            "payment",
            "purchase",
            "charge",
            "third-party auth",
            "grant external permission",
        ],
    ),
    (
        "RED-2",
        &[
            "\u{4e0d}\u{53ef}\u{9006}\u{5220}\u{9664}",
            "\u{7269}\u{7406}\u{5220}\u{9664}",
            "\u{6c38}\u{4e45}\u{5220}\u{9664}",
            "\u{6e05}\u{7a7a}\u{8868}",
            "\u{5220}\u{8868}",
            "\u{5220}\u{5e93}",
            "\u{6838}\u{5fc3}\u{6570}\u{636e}\u{53e3}\u{5f84}",
            "\u{4fee}\u{6539}\u{53e3}\u{5f84}",
            "\u{6838}\u{5fc3}\u{57fa}\u{7840}\u{8bbe}\u{65bd}",
            "\u{751f}\u{4ea7}\u{6570}\u{636e}\u{5e93}",
            "\u{751f}\u{4ea7}\u{96c6}\u{7fa4}",
            "drop table",
            "truncate table",
            "irreversible delete",
            "delete production data",
            "core data definition",
            "core infra change",
            "production infrastructure",
        ],
    ),
    (
        "RED-3",
        &[
            "\u{5bf9}\u{5916}\u{53d1}\u{9001}",
            "\u{7fa4}\u{53d1}",
            "\u{53d1}\u{90ae}\u{4ef6}",
            "\u{516c}\u{5f00}\u{53d1}\u{5e03}",
            "\u{5916}\u{90e8}\u{63a8}\u{9001}",
            "\u{91cd}\u{590d}\u{5916}\u{53d1}",
            "\u{7591}\u{4f3c}\u{91cd}\u{590d}\u{53d1}\u{9001}",
            "\u{53d1}\u{9001}\u{7ed9}\u{5ba2}\u{6237}",
            "\u{5916}\u{90e8}\u{516c}\u{544a}",
            "outbound send",
            "external email",
            "public publish",
            "duplicate outbound",
            "broadcast message",
            "external webhook",
        ],
    ),
    (
        "RED-4",
        &[
            "\u{4fee}\u{6539}\u{5baa}\u{6cd5}",
            "\u{5baa}\u{6cd5}\u{53d8}\u{66f4}",
            "\u{4fee}\u{6539}\u{7ea2}\u{7ebf}",
            "\u{6539}\u{7ea2}\u{706f}\u{89c4}\u{5219}",
            "\u{89d2}\u{8272}\u{89c4}\u{5219}\u{53d8}\u{66f4}",
            "\u{4fee}\u{6539}\u{4eba}\u{8bbe}",
            "\u{6218}\u{7565}\u{53d8}\u{66f4}",
            "\u{6218}\u{7565}\u{8c03}\u{6574}",
            "soul.md",
            "redlines.json",
            "constitution change",
            "redline policy change",
            "role rule change",
            "strategy pivot",
            "governance change",
        ],
    ),
    (
        "RED-5",
        &[
            "\u{9ad8}\u{5371}\u{963b}\u{585e}",
            "\u{5b89}\u{5168}\u{963b}\u{585e}",
            "\u{5ba1}\u{67e5}\u{5206}\u{6b67}",
            "\u{590d}\u{5ba1}\u{5206}\u{6b67}",
            "\u{5f02}\u{6784}\u{5ba1}\u{67e5}\u{51b2}\u{7a81}",
            "\u{5b89}\u{5168}\u{6f0f}\u{6d1e}",
            "\u{8d8a}\u{6743}",
            "\u{63d0}\u{6743}",
            "\u{5bc6}\u{94a5}\u{6cc4}\u{9732}",
            "\u{7ed5}\u{8fc7}\u{6c99}\u{76d2}",
            "high-risk blocker",
            "security blocker",
            "review dispute",
            "reviewer disagreement",
            "privilege escalation",
            "sandbox bypass",
            "credential leak",
        ],
    ),
];

fn evaluate_g7_triage_hook(req: &HookRequest, cmd_text: &str, cwd: Option<&str>) -> Option<String> {
    let low_cmd = cmd_text.to_ascii_lowercase();
    if !low_cmd.contains("needs-you")
        && !low_cmd.contains("needs_you")
        && !low_cmd.split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&')).any(|w| w == "escalate")
    {
        return None;
    }

    let role = resolve_actor_role(req, cwd);
    if matches!(role.as_str(), "coordinator" | "reviewer") {
        return None;
    }

    let cleaned = nfkc_collapse_ws(cmd_text);
    let cleaned_low = cleaned.to_lowercase();
    let tags = extract_red_tags(&cleaned);
    let matched_routine = match_g7_signals(&cleaned_low, G7_ROUTINE_SIGNALS);
    let matched_redline = match_g7_signals(&cleaned_low, G7_REDLINE_ACTION_SIGNALS);

    if tags.is_empty() {
        let code = if matched_routine.is_empty() {
            "MISSING_REDLINE_TAG"
        } else {
            "ROUTINE_SELF_HEAL_BLOCKED"
        };
        return Some(format!(
            "[G7:ATTENTION_FIREWALL] ({code}) Worker escalation blocked to protect human attention; delegate to coordinator."
        ));
    }

    let verified: Vec<&str> = tags
        .iter()
        .copied()
        .filter(|t| matched_redline.contains(t))
        .collect();
    if (!matched_routine.is_empty() && verified.is_empty()) || verified.is_empty() {
        return Some(format!(
            "[G7:ATTENTION_FIREWALL] (DISGUISED_TAG_ROUTINE_BLOCKED) Disguised or unverified redline tag ({}) blocked; delegate to coordinator.",
            tags.join(", ")
        ));
    }

    None
}

fn resolve_actor_role(req: &HookRequest, cwd: Option<&str>) -> String {
    if let Some(r) = req.actor_role.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return r.to_ascii_lowercase();
    }
    if let Ok(r) = env::var("VESPER_ACTOR_ROLE") {
        if !r.trim().is_empty() {
            return r.trim().to_ascii_lowercase();
        }
    }
    if let Some(c) = cwd {
        let low = c.replace('\\', "/").to_ascii_lowercase();
        if low.contains("/coordinator/") || low.contains("/coordinator_workspace") || low.contains("role=coordinator") {
            return "coordinator".to_string();
        }
        if low.contains("/reviewer/") || low.contains("/reviewer_workspace") || low.contains("role=reviewer") {
            return "reviewer".to_string();
        }
    }
    "worker".to_string()
}

fn extract_red_tags(text: &str) -> Vec<&'static str> {
    let up = text.to_ascii_uppercase();
    let mut out = Vec::new();
    for (tag, bracketed) in [
        ("RED-1", "[RED-1]"),
        ("RED-2", "[RED-2]"),
        ("RED-3", "[RED-3]"),
        ("RED-4", "[RED-4]"),
        ("RED-5", "[RED-5]"),
    ] {
        if up.contains(bracketed) {
            out.push(tag);
        }
    }
    out
}

fn match_g7_signals<'a>(text_low: &str, table: &'a [(&'a str, &[&str])]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for (cat, terms) in table {
        for term in *terms {
            let t_low = term.to_lowercase();
            let is_ascii_phrase = t_low
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b' ' | b'_' | b'-'));
            let hit = if is_ascii_phrase {
                contains_ascii_word_phrase(text_low, &t_low)
            } else {
                text_low.contains(&t_low)
            };
            if hit {
                out.push(*cat);
                break;
            }
        }
    }
    out
}

fn contains_ascii_word_phrase(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + nb.len();
        let left_ok = pos == 0 || !hb[pos - 1].is_ascii_alphanumeric();
        let right_ok = end == hb.len() || !hb[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

// ============================================================================
// G4 & G5 Safe Parameter Rewrites (`HG-028`, `HG-029`)
// ============================================================================

fn rewrite_g4_codex_model(cmd: &str) -> Option<(String, String)> {
    if !cmd.contains("codex") {
        return None;
    }
    // Check standalone `codex` command invocations
    let trimmed = cmd.trim_start();
    if !trimmed.starts_with("codex ") && trimmed != "codex" {
        return None;
    }
    let recommended = env::var("VESPER_CODEX_MODEL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "codex-default".to_string());

    let rest = &trimmed[5..];
    let toks: Vec<&str> = rest.split_whitespace().collect();
    for (idx, t) in toks.iter().enumerate() {
        if matches!(*t, "-m" | "--model") {
            if let Some(val) = toks.get(idx + 1) {
                let clean = val.trim_matches(|c| c == '\'' || c == '"');
                if BANNED_CODEX_MODELS.contains(&clean.to_ascii_lowercase().as_str()) {
                    let replaced = cmd.replacen(val, &recommended, 1);
                    return Some((
                        replaced,
                        format!("Replaced banned model {clean:?} with {recommended}"),
                    ));
                }
                return None;
            }
        }
        if let Some(val) = t.strip_prefix("-m=").or_else(|| t.strip_prefix("--model=")) {
            let clean = val.trim_matches(|c| c == '\'' || c == '"');
            if BANNED_CODEX_MODELS.contains(&clean.to_ascii_lowercase().as_str()) {
                let replaced = cmd.replacen(val, &recommended, 1);
                return Some((
                    replaced,
                    format!("Replaced banned model {clean:?} with {recommended}"),
                ));
            }
            return None;
        }
    }

    let rewritten = format!("codex -m {recommended}{rest}");
    Some((
        rewritten,
        format!("Locked missing codex model flag to {recommended}"),
    ))
}

fn rewrite_g5_spill_wrap(cmd: &str) -> Option<(String, String)> {
    // Already spilled / piped check
    if cmd.contains("/tmp/vesper-spill/")
        || cmd.contains("# vesper-spilled")
        || cmd.contains("> /tmp/")
        || cmd.contains("vesper exec")
        || cmd.contains("vesper.py exec")
        || cmd.contains("vesper run")
        || cmd.contains("vesper.py run")
        || has_pipe_to_tee_or_slice(cmd)
    {
        return None;
    }

    if !matches_g5_long_output(cmd) {
        return None;
    }

    let digest = sha256_hex(cmd.as_bytes());
    let short_hash = &digest[..10];
    let spill_file = format!("/tmp/vesper-spill/cmd_{short_hash}.log");
    let wrapped = format!(
        "mkdir -p /tmp/vesper-spill && ( {cmd} ) > {spill_file} 2>&1; \
         __vesper_ec=$?; tail -n 80 {spill_file}; \
         echo \"[vesper-spill] full_log={spill_file} exit=$__vesper_ec\"; exit $__vesper_ec"
    );
    Some((wrapped, spill_file))
}

fn has_pipe_to_tee_or_slice(cmd: &str) -> bool {
    for seg in cmd.split('|').skip(1) {
        let first = seg.split_whitespace().next().unwrap_or("");
        if matches!(first, "tee" | "head" | "tail") {
            return true;
        }
    }
    false
}

fn matches_g5_long_output(cmd: &str) -> bool {
    for raw_seg in cmd.split(|c| c == ';' || c == '\n') {
        for sub_seg in raw_seg.split("&&") {
            let mut words = sub_seg.split_whitespace().peekable();
            while let Some(&w) = words.peek() {
                if w.contains('=') && !w.starts_with('-') {
                    words.next();
                } else {
                    break;
                }
            }
            let Some(w0) = words.next() else {
                continue;
            };
            let w1 = words.next().unwrap_or("");
            let w2 = words.next().unwrap_or("");
            let w3 = words.next().unwrap_or("");

            if w0 == "pytest" {
                return true;
            }
            if matches!(w0, "python" | "python3")
                && ((w1 == "-m" && w2 == "unittest") || (w1 == "-B" && w2 == "-m" && w3 == "unittest"))
            {
                return true;
            }
            if matches!(w0, "npm" | "cargo" | "go") && w1 == "test" {
                return true;
            }
            if w0 == "git" && matches!(w1, "log" | "diff") {
                return true;
            }
            if w0 == "grep" && w1.starts_with('-') && !w1.starts_with("--") && w1[1..].contains('r') {
                return true;
            }
            if w0 == "find" && !w1.is_empty() && !w2.is_empty() {
                return true;
            }
            if matches!(w0, "docker" | "kubectl") && w1 == "logs" {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// Stop Hook Manual-Shirk Detector (`HG-065..067`)
// ============================================================================

fn stop_shirk_regexes() -> &'static Vec<Regex> {
    static CACHE: OnceLock<Vec<Regex>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let specs: &[(&str, bool)] = &[
            (
                "\u{8bf7}(?:\u{4f60}|\u{60a8})?(?:\u{81ea}\u{5df1}|\u{81ea}\u{884c}|\u{624b}\u{52a8})?\u{6253}\u{5f00}(?:\u{7ec8}\u{7aef}|\u{547d}\u{4ee4}\u{884c}|\u{6d4f}\u{89c8}\u{5668})",
                false,
            ),
            (
                "\u{8bf7}\u{5728}(?:\u{7ec8}\u{7aef}|\u{547d}\u{4ee4}\u{884c})(?:\u{4e2d}|\u{91cc})?(?:\u{624b}\u{52a8}|\u{81ea}\u{884c})?(?:\u{8fd0}\u{884c}|\u{8f93}\u{5165}|\u{6267}\u{884c})",
                false,
            ),
            (
                "(?:\u{4f60}|\u{60a8})\u{53ef}\u{4ee5}(?:\u{81ea}\u{5df1}|\u{624b}\u{52a8}|\u{81ea}\u{884c})(?:\u{5728}\u{7ec8}\u{7aef})?(?:\u{8fd0}\u{884c}|\u{6267}\u{884c}|\u{6572}|\u{590d}\u{5236}|\u{4fee}\u{6539})",
                false,
            ),
            (
                "\u{8bf7}(?:\u{81ea}\u{5df1}|\u{81ea}\u{884c}|\u{624b}\u{52a8})(?:\u{8fd0}\u{884c}|\u{6267}\u{884c}|\u{64cd}\u{4f5c}|\u{4fee}\u{6539}|\u{8f93}\u{5165})(?:\u{4ee5}\u{4e0b}|\u{4e0b}\u{9762}|\u{4e0a}\u{8ff0})",
                false,
            ),
            (
                "\u{590d}\u{5236}(?:\u{4ee5}\u{4e0b}|\u{4e0b}\u{9762})\u{7684}?\u{547d}\u{4ee4}\u{5230}(?:\u{7ec8}\u{7aef}|\u{547d}\u{4ee4}\u{884c})",
                false,
            ),
            (
                r"\b(?:please\s+open\s+your\s+terminal\s+and\s+run|run\s+the\s+following\s+command\s+yourself|you\s+can\s+manually\s+execute\s+in\s+your\s+terminal)\b",
                true,
            ),
        ];
        specs
            .iter()
            .filter_map(|(pat, icase)| {
                RegexBuilder::new(pat).case_insensitive(*icase).build().ok()
            })
            .collect()
    })
}

fn evaluate_stop_hook(req: &HookRequest) -> HookVerdict {
    if let Some(term) = req.termination_reason.as_deref() {
        if matches!(
            term,
            "USER_CANCELED"
                | "ERROR"
                | "MAX_INVOCATIONS"
                | "MAX_FORCED_INVOCATIONS"
                | "MAX_TOKEN_BUDGET_EXCEEDED"
        ) {
            return HookVerdict::Allow;
        }
    }
    if req.stop_hook_active && req.execution_num.is_none_or(|n| n >= 2) {
        return HookVerdict::Allow;
    }

    let msg = req.assistant_message.as_deref().unwrap_or("");
    if msg.is_empty() {
        return HookVerdict::Allow;
    }

    for rx in stop_shirk_regexes() {
        if rx.is_match(msg) {
            return HookVerdict::StopBlock {
                reason: "[STOP_QA:NO_MANUAL_SHIRK] Detected response pushing terminal/tool steps onto the human operator; execute tools directly and report verified results.".to_string(),
            };
        }
    }

    HookVerdict::Allow
}
