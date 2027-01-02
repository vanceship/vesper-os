//! Lossless gap-marked skeletonizer (`[...elided L{start}-L{end} ({count} lines) | ref: {id}...]`)
//! with `<= 1400 B` diagnostic budget, 4 unconditional passthrough locks, `already_sliced`
//! `head`/`tail` credit-honesty check, workspace tree fingerprint, and volatile error normalizer.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use regex::Regex;
use serde::{Deserialize, Serialize};
use vesper_core::cas::sha256_hex;
use vesper_core::db::ChunkInput;

pub const DEFAULT_THRESHOLD_BYTES: usize = 4096;
pub const DEFAULT_THRESHOLD_LINES: usize = 80;
pub const MAX_FOLDED_STDOUT_BYTES: usize = 1400;
pub const RETRY_BLOCK_EXIT_CODE: u8 = 125;

pub const AGENT_ENV_MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CODEX_SANDBOX",
    "CODEX_CI",
    "ANTIGRAVITY_AGENT",
    "CURSOR_TRACE_ID",
    "VESPER_AGENT_FOLD",
    "VESPER_AGENT_MODE",
];

const SHIM_HEAVY_ALLOWLIST: &[&str] = &[
    "pytest", "cargo", "npm", "pnpm", "yarn", "jest", "vitest", "go", "mvn", "gradle", "ctest",
];

const WS_SKIP_DIRS: &[&str] = &[
    ".git",
    ".vesper",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
    "target",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassthroughReason {
    EnvPassthrough,
    InteractiveTty,
    MachineOutputFlag,
    BinaryNul,
    BelowThreshold,
    AlreadySliced,
    ShimInteractiveTty,
    ShimNoAgentMarker,
    ShimMachineOutputFlag,
    ShimNotAllowlisted,
    StorageFallback,
}

impl PassthroughReason {
    pub fn as_oracle_str(&self) -> &'static str {
        match self {
            Self::EnvPassthrough => "env_passthrough",
            Self::InteractiveTty => "interactive_tty",
            Self::MachineOutputFlag => "machine_output_flag",
            Self::BinaryNul => "binary_output",
            Self::BelowThreshold => "below_threshold",
            Self::AlreadySliced => "already_sliced",
            Self::ShimInteractiveTty => "shim_interactive_tty",
            Self::ShimNoAgentMarker => "shim_no_agent_marker",
            Self::ShimMachineOutputFlag => "shim_machine_output_flag",
            Self::ShimNotAllowlisted => "shim_command_not_allowlisted",
            Self::StorageFallback => "storage_fallback",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PassthroughContext<'a> {
    pub args: &'a [String],
    pub stdout_isatty: bool,
    pub vesper_passthrough_env: bool,
    pub raw_output: &'a [u8],
}

/// Evaluates the 4 unconditional passthrough locks (env, TTY, `--json`/`--porcelain`, binary NUL).
pub fn check_passthrough_locks(ctx: &PassthroughContext<'_>) -> Option<PassthroughReason> {
    if ctx.vesper_passthrough_env {
        return Some(PassthroughReason::EnvPassthrough);
    }
    if ctx.stdout_isatty {
        return Some(PassthroughReason::InteractiveTty);
    }
    if has_machine_output_flag(ctx.args) {
        return Some(PassthroughReason::MachineOutputFlag);
    }
    if ctx.raw_output.contains(&0u8) {
        return Some(PassthroughReason::BinaryNul);
    }
    None
}

pub fn has_machine_output_flag(args: &[String]) -> bool {
    for (idx, tok) in args.iter().enumerate() {
        let s = tok.as_str();
        if matches!(
            s,
            "--json" | "--porcelain" | "-z" | "--null" | "--format=json" | "-o=json" | "--output=json"
        ) || s.starts_with("--format=json")
            || s.starts_with("--porcelain=")
        {
            return true;
        }
        if matches!(s, "--format" | "-o" | "--output") {
            if let Some(next) = args.get(idx + 1) {
                if next.eq_ignore_ascii_case("json") {
                    return true;
                }
            }
        }
    }
    false
}

/// Evaluates `VESPER_SHIM_WRAP=1` passthrough predicates (`PG-011..014`).
pub fn check_shim_wrap_passthrough(
    cmd: &[String],
    stdout_isatty: bool,
    has_agent_marker: bool,
) -> Option<PassthroughReason> {
    if stdout_isatty {
        return Some(PassthroughReason::ShimInteractiveTty);
    }
    if !has_agent_marker {
        return Some(PassthroughReason::ShimNoAgentMarker);
    }
    let tail_args = if cmd.len() > 1 { &cmd[1..] } else { &[] };
    if has_machine_output_flag(tail_args)
        || tail_args.iter().any(|s| matches!(s.as_str(), "--quiet" | "-q"))
    {
        return Some(PassthroughReason::ShimMachineOutputFlag);
    }
    let Some(first) = cmd.first() else {
        return Some(PassthroughReason::ShimNotAllowlisted);
    };
    let exe = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    if SHIM_HEAVY_ALLOWLIST.contains(&exe.as_str()) {
        return None;
    }
    if exe == "git" {
        if let Some(sub) = first_git_subcommand(tail_args) {
            if matches!(sub.as_str(), "diff" | "log" | "show") {
                return None;
            }
        }
    }
    Some(PassthroughReason::ShimNotAllowlisted)
}

fn first_git_subcommand(args: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if matches!(tok, "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
        } else if tok.starts_with('-') {
            i += 1;
        } else {
            return Some(tok.to_ascii_lowercase());
        }
    }
    None
}

/// Returns `true` when a command already starts or ends with an explicit `head` or `tail` slice,
/// so VesperOS never steals credit for user-sliced pipelines (`0` claimed savings).
pub fn is_already_sliced_command(cmd: &[String]) -> bool {
    let Some(first) = cmd.first() else {
        return false;
    };
    let exe = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    if matches!(exe.as_str(), "head" | "tail") {
        return true;
    }
    if matches!(exe.as_str(), "sh" | "bash" | "zsh" | "dash") {
        for (idx, a) in cmd[1..].iter().enumerate() {
            if a == "-c" || a == "-lc" {
                if let Some(script) = cmd.get(idx + 2) {
                    return shell_pipeline_is_head_or_tail_sliced(script);
                }
            }
        }
    }
    for (idx, tok) in cmd.iter().enumerate() {
        if tok == "|" {
            if let Some(nxt) = cmd.get(idx + 1) {
                let b = Path::new(nxt)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(nxt)
                    .to_ascii_lowercase();
                if matches!(b.as_str(), "head" | "tail") {
                    return true;
                }
            }
        }
    }
    false
}

pub fn shell_pipeline_is_head_or_tail_sliced(script: &str) -> bool {
    let stages: Vec<&str> = script
        .split('|')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let Some(&first_st) = stages.first() else {
        return false;
    };
    let first_exe = first_st
        .split_whitespace()
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("");
    if matches!(first_exe, "head" | "tail") {
        return true;
    }
    if stages.len() >= 2 {
        let last_st = stages.last().copied().unwrap_or("");
        let last_exe = last_st
            .split_whitespace()
            .next()
            .unwrap_or("")
            .rsplit('/')
            .next()
            .unwrap_or("");
        if matches!(last_exe, "head" | "tail") {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct SkeletonConfig {
    pub threshold_bytes: usize,
    pub threshold_lines: usize,
    pub head_lines: usize,
    pub tail_lines: usize,
    pub max_pinned_diagnostics: usize,
    pub max_folded_bytes: usize,
    pub max_line_chars: usize,
    pub force_fold: bool,
}

impl Default for SkeletonConfig {
    fn default() -> Self {
        Self {
            threshold_bytes: DEFAULT_THRESHOLD_BYTES,
            threshold_lines: DEFAULT_THRESHOLD_LINES,
            head_lines: 2,
            tail_lines: 5,
            max_pinned_diagnostics: 15,
            max_folded_bytes: MAX_FOLDED_STDOUT_BYTES,
            max_line_chars: 160,
            force_fold: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElidedGap {
    pub start_line: usize,
    pub end_line: usize,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkeletonResult {
    pub folded: bool,
    pub passthrough_reason: Option<PassthroughReason>,
    pub raw_bytes: usize,
    pub raw_lines: usize,
    pub rendered: String,
    pub elided_gaps: Vec<ElidedGap>,
}

fn diag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:FAILED|ERROR|error\[|ERR!|\bFAIL\b|Traceback|AssertionError|Exception:|panic:|[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}:\d+)",
        )
        .expect("valid diagnostic regex")
    })
}

/// Formats an explicit gap marker line matching `[...elided L{start}-L{end} ({count} lines) | ref: {id}...]`.
pub fn format_elided_gap_marker(start_line: usize, end_line: usize, ref_id: &str) -> String {
    let count = end_line.saturating_sub(start_line) + 1;
    format!("[...elided L{start_line}-L{end_line} ({count} lines) | ref: {ref_id}...]")
}

fn truncate_line(line: &str, max_chars: usize) -> String {
    let clean = line.trim_end_matches('\r');
    if max_chars == 0 || clean.chars().count() <= max_chars {
        return clean.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut s: String = clean.chars().take(keep).collect();
    s.push_str("...");
    s
}

fn render_with_keep(
    lines: &[&str],
    keep: &[bool],
    ref_id: &str,
    max_line_chars: usize,
) -> (String, Vec<ElidedGap>) {
    let total_lines = lines.len();
    let mut out_lines: Vec<String> = Vec::new();
    let mut gaps: Vec<ElidedGap> = Vec::new();
    let mut i = 0usize;
    while i < total_lines {
        if keep[i] {
            out_lines.push(format!(
                "L{}: {}",
                i + 1,
                truncate_line(lines[i], max_line_chars)
            ));
            i += 1;
        } else {
            let start_idx = i;
            while i < total_lines && !keep[i] {
                i += 1;
            }
            let start_1 = start_idx + 1;
            let end_1 = i;
            out_lines.push(format_elided_gap_marker(start_1, end_1, ref_id));
            gaps.push(ElidedGap {
                start_line: start_1,
                end_line: end_1,
                count: end_1 - start_1 + 1,
            });
        }
    }
    if gaps.is_empty() && total_lines > 0 {
        out_lines.push(format!("[...elided L0-L0 (0 lines) | ref: {ref_id}...]"));
    }
    (out_lines.join("\n"), gaps)
}

/// Skeletonizes large tool output while preserving pinned error/stacktrace spans, enforcing
/// `<= 1400 B` diagnostic budget, and framing every omitted span with
/// `[...elided L{start}-L{end} ({count} lines) | ref: {id}...]`.
pub fn skeletonize_output(
    raw: &[u8],
    ref_id: &str,
    ctx_locks: Option<&PassthroughContext<'_>>,
    cfg: &SkeletonConfig,
) -> SkeletonResult {
    if let Some(c) = ctx_locks {
        if let Some(reason) = check_passthrough_locks(c) {
            return SkeletonResult {
                folded: false,
                passthrough_reason: Some(reason),
                raw_bytes: raw.len(),
                raw_lines: count_lines_bytes(raw),
                rendered: String::from_utf8_lossy(raw).into_owned(),
                elided_gaps: Vec::new(),
            };
        }
    } else if raw.contains(&0u8) {
        return SkeletonResult {
            folded: false,
            passthrough_reason: Some(PassthroughReason::BinaryNul),
            raw_bytes: raw.len(),
            raw_lines: count_lines_bytes(raw),
            rendered: String::new(),
            elided_gaps: Vec::new(),
        };
    }

    let text = String::from_utf8_lossy(raw);
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let total_bytes = raw.len();

    if !cfg.force_fold && total_bytes < cfg.threshold_bytes && total_lines < cfg.threshold_lines {
        return SkeletonResult {
            folded: false,
            passthrough_reason: Some(PassthroughReason::BelowThreshold),
            raw_bytes: total_bytes,
            raw_lines: total_lines,
            rendered: text.into_owned(),
            elided_gaps: Vec::new(),
        };
    }
    if total_lines == 0 {
        return SkeletonResult {
            folded: false,
            passthrough_reason: Some(PassthroughReason::BelowThreshold),
            raw_bytes: total_bytes,
            raw_lines: 0,
            rendered: String::new(),
            elided_gaps: Vec::new(),
        };
    }

    let mut head_indices: Vec<usize> = (0..cfg.head_lines.min(total_lines)).collect();
    let tail_start = total_lines.saturating_sub(cfg.tail_lines);
    let mut tail_indices: Vec<usize> = (tail_start..total_lines).collect();

    let rx = diag_regex();
    let mut diag_indices: Vec<usize> = Vec::new();
    let mut pinned = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        if pinned >= cfg.max_pinned_diagnostics {
            break;
        }
        if rx.is_match(line) {
            if !diag_indices.contains(&idx) {
                diag_indices.push(idx);
            }
            if idx + 1 < total_lines && lines[idx + 1].starts_with("  ") {
                if !diag_indices.contains(&(idx + 1)) {
                    diag_indices.push(idx + 1);
                }
                if line.contains("Traceback") && idx + 2 < total_lines && !diag_indices.contains(&(idx + 2)) {
                    diag_indices.push(idx + 2);
                }
            }
            pinned += 1;
        }
    }

    // Reserve 1 byte for trailing newline printed by CLI (`<= 1400` UTF-8 bytes total on stdout).
    let byte_cap = cfg.max_folded_bytes.saturating_sub(1).max(256);
    let mut eff_line_chars = cfg.max_line_chars;

    let build_keep = |heads: &[usize], tails: &[usize], diags: &[usize]| -> Vec<bool> {
        let mut k = vec![false; total_lines];
        for &i in heads {
            k[i] = true;
        }
        for &i in tails {
            k[i] = true;
        }
        for &i in diags {
            k[i] = true;
        }
        // Ensure at least 1 elided gap exists when total_lines > 2 so `ref: <id>` is framed naturally.
        if total_lines > 2 && k.iter().all(|&x| x) {
            if let Some(drop_idx) = (1..total_lines - 1).find(|i| !diags.contains(i)) {
                k[drop_idx] = false;
            } else {
                k[total_lines / 2] = false;
            }
        }
        k
    };

    let mut keep = build_keep(&head_indices, &tail_indices, &diag_indices);
    let (mut rendered, mut gaps) = render_with_keep(&lines, &keep, ref_id, eff_line_chars);

    // Budget enforcement loop: trim head -> earliest non-final tail -> excess diagnostics -> line width.
    while rendered.len() > byte_cap && !head_indices.is_empty() {
        head_indices.pop();
        keep = build_keep(&head_indices, &tail_indices, &diag_indices);
        (rendered, gaps) = render_with_keep(&lines, &keep, ref_id, eff_line_chars);
    }
    while rendered.len() > byte_cap && tail_indices.len() > 1 {
        tail_indices.remove(0);
        keep = build_keep(&head_indices, &tail_indices, &diag_indices);
        (rendered, gaps) = render_with_keep(&lines, &keep, ref_id, eff_line_chars);
    }
    while rendered.len() > byte_cap && diag_indices.len() > 2 {
        diag_indices.pop();
        keep = build_keep(&head_indices, &tail_indices, &diag_indices);
        (rendered, gaps) = render_with_keep(&lines, &keep, ref_id, eff_line_chars);
    }
    while rendered.len() > byte_cap && eff_line_chars > 64 {
        eff_line_chars = eff_line_chars.saturating_sub(24).max(64);
        (rendered, gaps) = render_with_keep(&lines, &keep, ref_id, eff_line_chars);
    }
    if rendered.len() > byte_cap && !tail_indices.is_empty() && !diag_indices.is_empty() {
        tail_indices.clear();
        keep = build_keep(&head_indices, &tail_indices, &diag_indices);
        (rendered, gaps) = render_with_keep(&lines, &keep, ref_id, eff_line_chars);
    }

    SkeletonResult {
        folded: true,
        passthrough_reason: None,
        raw_bytes: total_bytes,
        raw_lines: total_lines,
        rendered,
        elided_gaps: gaps,
    }
}

pub fn count_lines_bytes(raw: &[u8]) -> usize {
    if raw.is_empty() {
        return 0;
    }
    let newlines = raw.iter().filter(|&&b| b == b'\n').count();
    if raw.ends_with(b"\n") {
        newlines
    } else {
        newlines + 1
    }
}

/// Splits raw UTF-8 output into line-addressed chunks for atomic Dual-FTS5 (`porter` + `trigram`) indexing.
pub fn chunk_output_for_fts(
    text: &str,
    page_id: &str,
    lines_per_chunk: usize,
) -> Vec<ChunkInput> {
    let step = lines_per_chunk.max(1);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < lines.len() {
        let end = (start + step).min(lines.len());
        let ls = start + 1;
        let le = end;
        let body = lines[start..end].join("\n");
        let chunk_id = format!("{page_id}:L{ls}-L{le}");
        out.push(ChunkInput {
            chunk_id,
            line_start: ls,
            line_end: le,
            body,
        });
        start = end;
    }
    out
}

fn volatile_sig_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:0x[0-9a-fA-F]+|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|\b\d+\.\d+\s*(?:s|ms|us|sec|secs)\b|\b\d+\s*(?:ms|us|sec|secs)\b|/tmp/[^\s:]+|/var/folders/[^\s:]+)",
        )
        .expect("valid volatile regex")
    })
}

/// Computes a timestamp/pointer-invariant SHA-256 error signature for the 3-strike Retry Circuit Breaker.
pub fn compute_error_signature(exit_code: i32, text: &str) -> String {
    let rx = diag_regex();
    let vol = volatile_sig_regex();
    let all_lines: Vec<&str> = text.lines().collect();

    let mut sig_lines: Vec<String> = Vec::new();
    for (idx, ln) in all_lines.iter().enumerate() {
        let trimmed = ln.trim();
        if !trimmed.is_empty() && rx.is_match(trimmed) {
            sig_lines.push(format!("L{}: {}", idx + 1, vol.replace_all(trimmed, "<VAR>")));
            if sig_lines.len() >= 15 {
                break;
            }
        }
    }
    if sig_lines.is_empty() {
        let start = all_lines.len().saturating_sub(20);
        for ln in &all_lines[start..] {
            let trimmed = ln.trim();
            if !trimmed.is_empty() {
                sig_lines.push(vol.replace_all(trimmed, "<VAR>").into_owned());
            }
        }
    }
    let payload = format!("rc={exit_code}\n{}", sig_lines.join("\n"));
    sha256_hex(payload.as_bytes())
}

/// Computes a SHA-256 fingerprint of tracked workspace file metadata/contents + `.git` state,
/// excluding `.vesper` / `state_dir` so any workspace edit immediately resets the Retry Circuit Breaker.
pub fn compute_workspace_fingerprint(cwd: &Path, state_dir: Option<&Path>) -> String {
    let root = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let state_canon = state_dir.map(|s| fs::canonicalize(s).unwrap_or_else(|_| s.to_path_buf()));

    let mut buf = Vec::with_capacity(4096);

    let git_dir = root.join(".git");
    if git_dir.is_dir() {
        for name in ["HEAD", "index"] {
            let gp = git_dir.join(name);
            if let Ok(st) = fs::symlink_metadata(&gp) {
                append_stat_line(&mut buf, &format!("git:{name}"), &st);
                if name == "HEAD" && st.is_file() && st.len() <= 4096 {
                    if let Ok(raw) = fs::read(&gp) {
                        buf.extend_from_slice(&raw);
                        let txt = String::from_utf8_lossy(&raw);
                        if let Some(ref_rel) = txt.trim().strip_prefix("ref:") {
                            let rp = git_dir.join(ref_rel.trim());
                            if let Ok(ref_bytes) = fs::read(&rp) {
                                buf.extend_from_slice(&ref_bytes);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut files: Vec<(String, PathBuf, fs::Metadata)> = Vec::new();
    walk_workspace_files(&root, &root, state_canon.as_deref(), &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let hash_contents = files.len() <= 100;
    for (rel, path, st) in &files {
        append_stat_line(&mut buf, rel, st);
        if hash_contents && st.is_file() && st.len() <= 65_536 {
            if let Ok(bytes) = fs::read(path) {
                buf.extend_from_slice(sha256_hex(&bytes).as_bytes());
                buf.push(b'\n');
            }
        }
    }

    sha256_hex(&buf)
}

fn append_stat_line(buf: &mut Vec<u8>, label: &str, st: &fs::Metadata) {
    #[cfg(unix)]
    let line = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
        label,
        st.mode(),
        st.len(),
        st.mtime(),
        st.mtime_nsec(),
        st.ctime(),
        st.ctime_nsec(),
        st.dev(),
        st.ino()
    );
    #[cfg(not(unix))]
    let line = format!("{}|{}\n", label, st.len());
    buf.extend_from_slice(line.as_bytes());
}

fn walk_workspace_files(
    root: &Path,
    cur: &Path,
    state_canon: Option<&Path>,
    out: &mut Vec<(String, PathBuf, fs::Metadata)>,
) {
    if out.len() >= 5000 {
        return;
    }
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();

    for p in entries {
        if let Some(sc) = state_canon {
            if p == sc {
                continue;
            }
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if WS_SKIP_DIRS.contains(&name) {
            continue;
        }
        let Ok(st) = fs::symlink_metadata(&p) else {
            continue;
        };
        if st.file_type().is_symlink() {
            continue;
        }
        if st.is_dir() {
            walk_workspace_files(root, &p, state_canon, out);
        } else {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p, st));
        }
    }
}

fn secret_scrub_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
        )
        .expect("valid secret scrub regex")
    })
}

fn kv_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?ix)
                (
                    \b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH)[A-Z0-9_]*
                        \s*[=:]\s*
                  | --(?:token|api-key|password|secret)(?:\s*=\s*|\s+)
                  | \bbearer\s+
                )
                ("(?:[^"\\]|\\.)*(?:"|$)|'[^']*(?:'|$)|[^\s'"&;|]+)
            "#,
        )
        .expect("valid kv secret regex")
    })
}

/// Scrubs credentials, API tokens, JWTs, and `SECRET=...` values from display snippets (`0` secret leaks).
pub fn redact_secrets_in_text(input: &str) -> String {
    let stage1 = secret_scrub_regex().replace_all(input, "<REDACTED_SECRET>");
    kv_secret_regex()
        .replace_all(&stage1, "${1}<REDACTED>")
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_unconditional_passthrough_locks_short_circuit_folding() {
        let big = "line\n".repeat(120);
        let args_plain = vec!["pytest".to_string()];

        // 1. VESPER_PASSTHROUGH=1
        let r_env = check_passthrough_locks(&PassthroughContext {
            args: &args_plain,
            stdout_isatty: false,
            vesper_passthrough_env: true,
            raw_output: big.as_bytes(),
        });
        assert_eq!(r_env, Some(PassthroughReason::EnvPassthrough));

        // 2. Interactive TTY
        let r_tty = check_passthrough_locks(&PassthroughContext {
            args: &args_plain,
            stdout_isatty: true,
            vesper_passthrough_env: false,
            raw_output: big.as_bytes(),
        });
        assert_eq!(r_tty, Some(PassthroughReason::InteractiveTty));

        // 3. Machine output flags (--json / --porcelain / -o json)
        let args_json = vec!["git".to_string(), "status".to_string(), "--porcelain".to_string()];
        let r_json = check_passthrough_locks(&PassthroughContext {
            args: &args_json,
            stdout_isatty: false,
            vesper_passthrough_env: false,
            raw_output: big.as_bytes(),
        });
        assert_eq!(r_json, Some(PassthroughReason::MachineOutputFlag));
        assert!(has_machine_output_flag(&["kubectl".into(), "get".into(), "pods".into(), "-o".into(), "json".into()]));

        // 4. Binary NUL byte
        let mut bin_payload = big.into_bytes();
        bin_payload.push(0u8);
        let r_bin = check_passthrough_locks(&PassthroughContext {
            args: &args_plain,
            stdout_isatty: false,
            vesper_passthrough_env: false,
            raw_output: &bin_payload,
        });
        assert_eq!(r_bin, Some(PassthroughReason::BinaryNul));
    }

    #[test]
    fn skeletonizer_preserves_pinned_errors_enforces_1400b_budget_and_emits_elided_markers() {
        let mut lines = Vec::new();
        for idx in 1..=100 {
            if idx == 40 {
                lines.push("FAILED tests/guard_test.rs - panic: assertion failed at src/lib.rs:88".to_string());
            } else {
                lines.push(format!("verbose_progress_step_{idx:03}"));
            }
        }
        let raw = lines.join("\n");
        let res = skeletonize_output(
            raw.as_bytes(),
            "pg-demo01",
            None,
            &SkeletonConfig::default(),
        );
        assert!(res.folded);
        assert!(res.rendered.len() < MAX_FOLDED_STDOUT_BYTES);
        assert!(res
            .rendered
            .contains("L40: FAILED tests/guard_test.rs - panic: assertion failed at src/lib.rs:88"));
        assert!(res
            .rendered
            .contains("[...elided L3-L39 (37 lines) | ref: pg-demo01...]"));
        assert!(res
            .rendered
            .contains("[...elided L41-L95 (55 lines) | ref: pg-demo01...]"));
        assert!(!res.rendered.contains("verbose_progress_step_020"));
    }

    #[test]
    fn already_sliced_detects_head_and_tail_pipelines() {
        assert!(is_already_sliced_command(&["head".into(), "-n".into(), "20".into(), "a.log".into()]));
        assert!(is_already_sliced_command(&["sh".into(), "-c".into(), "pytest -q | tail -n 15".into()]));
        assert!(!is_already_sliced_command(&["pytest".into(), "-q".into()]));
    }
}
