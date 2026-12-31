//! Deterministic shell AST, heredoc, ANSI-C quoting, inline-Python, 13-utility write-target,
//! and tar/zip archive Zip-Slip inspector for VesperOS `vesper-guard`.
//! Zero external process spawns; 100% pure ASCII source (`byte < 128`).

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::gates::{
    classify_g3_recursive_delete, find_dir_prefix_protected_hits, is_critical_root_target,
    is_g1_raw_cred_or_secret, is_g2_outbound_argv, is_secret_path, CustomPolicy,
};

pub const MAX_NESTED_DEPTH: usize = 4;

#[derive(Debug, Default, Clone)]
pub struct ShellAnalysis {
    pub parse_error: bool,
    pub g1_reason: Option<String>,
    pub g2_outbound: bool,
    pub g3_reason: Option<String>,
    pub g3_confirm_reason: Option<String>,
    pub g6_deny_reason: Option<String>,
    pub g6_targets: Vec<String>,
    pub g6_delete_targets: Vec<String>,
    pub g6_write_targets: Vec<String>,
    pub all_write_targets: Vec<String>,
    pub all_delete_targets: Vec<String>,
    pub dir_prefix_targets: Vec<String>,
    pub guarded_scripts: Vec<String>,
    pub unverified_pipe_reason: Option<String>,
}

impl ShellAnalysis {
    fn merge(&mut self, child: ShellAnalysis) {
        if child.parse_error {
            self.parse_error = true;
        }
        if self.g1_reason.is_none() {
            self.g1_reason = child.g1_reason;
        }
        if child.g2_outbound {
            self.g2_outbound = true;
        }
        if self.g3_reason.is_none() {
            self.g3_reason = child.g3_reason;
        }
        if self.g3_confirm_reason.is_none() {
            self.g3_confirm_reason = child.g3_confirm_reason;
        }
        if self.g6_deny_reason.is_none() {
            self.g6_deny_reason = child.g6_deny_reason;
        }
        if self.unverified_pipe_reason.is_none() {
            self.unverified_pipe_reason = child.unverified_pipe_reason;
        }
        self.g6_targets.extend(child.g6_targets);
        self.g6_delete_targets.extend(child.g6_delete_targets);
        self.g6_write_targets.extend(child.g6_write_targets);
        self.all_write_targets.extend(child.all_write_targets);
        self.all_delete_targets.extend(child.all_delete_targets);
        self.dir_prefix_targets.extend(child.dir_prefix_targets);
        self.guarded_scripts.extend(child.guarded_scripts);
    }

    fn record_write_target(&mut self, target: &str, ctx: &EvalCtx<'_>) {
        let t = target.trim();
        if t.is_empty() || t == "/dev/null" || t == "-" {
            return;
        }
        if self.g1_reason.is_none() && is_secret_path(t) {
            self.g1_reason = Some(
                "[G1:SECRET_ACCESS_BLOCKED] Shell command writes to restricted secret path."
                    .to_string(),
            );
        }
        if self.g3_reason.is_none() && is_critical_root_target(t) {
            self.g3_reason = Some(format!(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Writing or overwriting critical root path {t:?} is forbidden."
            ));
        }
        if ctx.is_protected(t) {
            self.g6_targets.push(t.to_string());
            self.g6_write_targets.push(t.to_string());
        }
        self.all_write_targets.push(t.to_string());
    }

    fn record_delete_target(&mut self, target: &str, ctx: &EvalCtx<'_>) {
        let t = target.trim();
        if t.is_empty() || t == "/dev/null" {
            return;
        }
        if self.g1_reason.is_none() && is_secret_path(t) {
            self.g1_reason = Some(
                "[G1:SECRET_ACCESS_BLOCKED] Shell command deletes restricted secret path."
                    .to_string(),
            );
        }
        if self.g3_reason.is_none() && is_critical_root_target(t) {
            self.g3_reason = Some(format!(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Deleting critical root path {t:?} is forbidden."
            ));
        }
        if ctx.is_protected(t) {
            self.g6_targets.push(t.to_string());
            self.g6_delete_targets.push(t.to_string());
        }
        self.all_delete_targets.push(t.to_string());
    }

    fn record_dir_prefix(&mut self, dir_target: &str, ctx: &EvalCtx<'_>) {
        let t = dir_target.trim();
        if t.is_empty() {
            return;
        }
        self.dir_prefix_targets.push(t.to_string());
        for hit in find_dir_prefix_protected_hits(&[t.to_string()], ctx.cwd, ctx.policy) {
            self.g6_targets.push(hit.clone());
            self.g6_write_targets.push(hit);
        }
    }
}

pub struct EvalCtx<'a> {
    pub g3_mode: &'a str,
    pub cwd: Option<&'a str>,
    pub policy: Option<&'a CustomPolicy>,
}

impl<'a> EvalCtx<'a> {
    pub fn is_protected(&self, path: &str) -> bool {
        crate::gates::is_protected_path_with_policy(path, self.cwd, self.policy)
    }

    pub fn is_guarded_script(&self, path: &str) -> bool {
        crate::gates::is_guarded_script_with_policy(path, self.cwd, self.policy)
    }

    pub fn resolve_fs_path(&self, raw: &str) -> PathBuf {
        let cleaned = raw.trim().trim_matches(|c| c == '\'' || c == '"');
        if let Some(rest) = cleaned.strip_prefix("~/") {
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home).join(rest);
            }
        }
        let p = Path::new(cleaned);
        if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(cwd) = self.cwd {
            Path::new(cwd).join(p)
        } else {
            p.to_path_buf()
        }
    }
}

#[derive(Debug, Clone)]
struct HeredocEntry {
    quoted: bool,
    body: String,
}

#[derive(Debug, Clone)]
struct LexToken {
    value: String,
    had_quotes_or_escapes: bool,
    is_op: bool,
}

pub fn analyze_shell_command(cmd_text: &str, ctx: &EvalCtx<'_>, depth: usize) -> ShellAnalysis {
    let mut out = ShellAnalysis::default();
    if depth > MAX_NESTED_DEPTH {
        out.g3_reason = Some(
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Maximum nested shell/interpreter depth (4) exceeded."
                .to_string(),
        );
        return out;
    }
    if cmd_text.trim().is_empty() {
        out.parse_error = true;
        return out;
    }

    // 1. Raw G1 credential / secret check across full text before splitting.
    if is_g1_raw_cred_or_secret(cmd_text) {
        out.g1_reason = Some(
            "[G1:SECRET_ACCESS_BLOCKED] Shell command touches restricted secret path or extracts credentials."
                .to_string(),
        );
    }

    // 2. Extract heredocs (`<<` / `<<-`, preserving `<<<` here-strings).
    let (outer_cmd, heredocs, hd_err) = extract_heredocs(cmd_text);
    if hd_err {
        out.parse_error = true;
        return out;
    }

    // 3. Extract and recursively analyze command/process substitutions in outer_cmd + unquoted heredocs.
    let mut sub_bodies = Vec::new();
    if !collect_substitutions(&outer_cmd, &mut sub_bodies) {
        out.parse_error = true;
        return out;
    }
    for hd in &heredocs {
        if !hd.quoted && !collect_substitutions(&hd.body, &mut sub_bodies) {
            out.parse_error = true;
            return out;
        }
    }
    for sub in sub_bodies {
        if depth >= MAX_NESTED_DEPTH {
            out.g3_reason = Some(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Maximum nested substitution depth (4) exceeded."
                    .to_string(),
            );
            return out;
        }
        let child = analyze_shell_command(&sub, ctx, depth + 1);
        out.merge(child);
    }

    // 4. Split outer command into lists (`;`, `\n`, `&&`, `||`, `&`, `(`, `)`) and pipelines (`|`, `|&`, NOT `>|`).
    let pipelines = match split_command_lists_and_pipelines(&outer_cmd) {
        Ok(p) => p,
        Err(()) => {
            out.parse_error = true;
            return out;
        }
    };

    for pipeline in pipelines {
        if pipeline.is_empty() {
            continue;
        }
        analyze_pipeline(&pipeline, &heredocs, ctx, depth, &mut out);
    }

    out
}

fn extract_heredocs(src: &str) -> (String, Vec<HeredocEntry>, bool) {
    if !src.contains("<<") {
        return (src.to_string(), Vec::new(), false);
    }
    let lines: Vec<&str> = src.split('\n').collect();
    let mut out_lines: Vec<String> = Vec::new();
    let mut heredocs: Vec<HeredocEntry> = Vec::new();
    let mut line_idx = 0usize;

    while line_idx < lines.len() {
        let line = lines[line_idx];
        let mut pending_on_line: Vec<(usize, bool, String, bool)> = Vec::new();
        let mut rewritten = String::with_capacity(line.len() + 16);
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_sq = false;
        let mut in_dq = false;
        let mut in_ansi = false;

        while i < bytes.len() {
            let b = bytes[i];
            if in_sq {
                rewritten.push(b as char);
                if b == b'\'' {
                    in_sq = false;
                }
                i += 1;
                continue;
            }
            if in_ansi {
                rewritten.push(b as char);
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    rewritten.push(bytes[i] as char);
                } else if b == b'\'' {
                    in_ansi = false;
                }
                i += 1;
                continue;
            }
            if in_dq {
                rewritten.push(b as char);
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    rewritten.push(bytes[i] as char);
                } else if b == b'"' {
                    in_dq = false;
                }
                i += 1;
                continue;
            }
            if b == b'\\' {
                if i + 1 < bytes.len() {
                    rewritten.push('\\');
                    rewritten.push(bytes[i + 1] as char);
                    i += 2;
                } else {
                    rewritten.push('\\');
                    i += 1;
                }
                continue;
            }
            if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                in_ansi = true;
                rewritten.push('$');
                rewritten.push('\'');
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_sq = true;
                rewritten.push('\'');
                i += 1;
                continue;
            }
            if b == b'"' {
                in_dq = true;
                rewritten.push('"');
                i += 1;
                continue;
            }
            if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b';' | b'|' | b'&' | b'(')) {
                rewritten.push_str(&line[i..]);
                break;
            }
            if b == b'<' && i + 1 < bytes.len() && bytes[i + 1] == b'<' {
                if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                    // `<<<` here-string, not a heredoc.
                    rewritten.push_str("<<<");
                    i += 3;
                    continue;
                }
                let strip_tabs = i + 2 < bytes.len() && bytes[i + 2] == b'-';
                let mut k = i + if strip_tabs { 3 } else { 2 };
                while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                    k += 1;
                }
                let (delim, quoted, next_k, err) = parse_heredoc_delim(line, k);
                if err || delim.is_empty() {
                    return (String::new(), Vec::new(), true);
                }
                let hd_id = heredocs.len();
                heredocs.push(HeredocEntry {
                    quoted,
                    body: String::new(),
                });
                pending_on_line.push((hd_id, strip_tabs, delim, quoted));
                rewritten.push(' ');
                rewritten.push_str(&format!("__VESPER_HD_{hd_id}__"));
                rewritten.push(' ');
                i = next_k;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            rewritten.push(ch);
            i += ch.len_utf8();
        }

        out_lines.push(rewritten);
        line_idx += 1;

        for (hd_id, strip_tabs, delim, _quoted) in pending_on_line {
            let mut body_lines = Vec::new();
            let mut terminated = false;
            while line_idx < lines.len() {
                let raw_l = lines[line_idx].trim_end_matches('\r');
                let check_l = if strip_tabs {
                    raw_l.trim_start_matches('\t')
                } else {
                    raw_l
                };
                line_idx += 1;
                if check_l == delim {
                    terminated = true;
                    break;
                }
                body_lines.push(check_l);
            }
            if !terminated {
                return (String::new(), Vec::new(), true);
            }
            heredocs[hd_id].body = body_lines.join("\n");
        }
    }

    (out_lines.join("\n"), heredocs, false)
}

fn parse_heredoc_delim(line: &str, start: usize) -> (String, bool, usize, bool) {
    let bytes = line.as_bytes();
    let mut i = start;
    let mut delim = String::new();
    let mut quoted = false;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b';' | b'&' | b'|' | b'<' | b'>' | b')' | b'\r') {
            break;
        }
        if b == b'\'' {
            quoted = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                let ch = line[i..].chars().next().unwrap();
                delim.push(ch);
                i += ch.len_utf8();
            }
            if i >= bytes.len() {
                return (String::new(), true, i, true);
            }
            i += 1;
        } else if b == b'"' {
            quoted = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                let ch = line[i..].chars().next().unwrap();
                delim.push(ch);
                i += ch.len_utf8();
            }
            if i >= bytes.len() {
                return (String::new(), true, i, true);
            }
            i += 1;
        } else if b == b'\\' {
            quoted = true;
            i += 1;
            if i >= bytes.len() {
                return (String::new(), true, i, true);
            }
            let ch = line[i..].chars().next().unwrap();
            delim.push(ch);
            i += ch.len_utf8();
        } else {
            let ch = line[i..].chars().next().unwrap();
            delim.push(ch);
            i += ch.len_utf8();
        }
    }
    (delim, quoted, i, false)
}

fn collect_substitutions(src: &str, out: &mut Vec<String>) -> bool {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_ansi = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_ansi {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_ansi = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            i += if i + 1 < bytes.len() { 2 } else { 1 };
            continue;
        }
        if !in_dq && b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            in_ansi = true;
            i += 2;
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_dq && b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b';' | b'|' | b'&' | b'(' | b'\n')) {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if (b == b'$' || (!in_dq && (b == b'<' || b == b'>'))) && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            // Skip arithmetic `$(( ... ))` expansion if balanced; still safe to inspect or skip double paren.
            let is_arith = b == b'$' && i + 2 < bytes.len() && bytes[i + 2] == b'(';
            if let Some((body, end_idx)) = extract_balanced_parens(src, i + 2) {
                if !is_arith {
                    out.push(body);
                } else {
                    // Still collect inner substitutions inside `$(( $(...) ))`.
                    if !collect_substitutions(&body, out) {
                        return false;
                    }
                }
                i = end_idx;
                continue;
            } else {
                return false;
            }
        }
        if b == b'`' {
            i += 1;
            let mut body = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'`' | b'$' | b'\\') {
                    body.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'`' {
                    closed = true;
                    i += 1;
                    break;
                }
                let ch = src[i..].chars().next().unwrap();
                body.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return false;
            }
            out.push(body);
            continue;
        }
        i += 1;
    }

    !in_sq && !in_dq && !in_ansi
}

fn extract_balanced_parens(src: &str, start_after_open: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let mut i = start_after_open;
    let mut depth = 1usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_ansi = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_ansi {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_ansi = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            i += if i + 1 < bytes.len() { 2 } else { 1 };
            continue;
        }
        if !in_dq && b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            in_ansi = true;
            i += 2;
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_dq && b == b'(' {
            depth += 1;
        } else if !in_dq && b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((src[start_after_open..i].to_string(), i + 1));
            }
        }
        i += 1;
    }
    None
}

fn split_command_lists_and_pipelines(src: &str) -> Result<Vec<Vec<String>>, ()> {
    let bytes = src.as_bytes();
    let mut lists: Vec<Vec<String>> = Vec::new();
    let mut cur_pipeline: Vec<String> = Vec::new();
    let mut cur_stage = String::new();

    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_ansi = false;
    let mut subst_paren_depth = 0usize;
    let mut in_backtick = false;

    let flush_stage = |stage: &mut String, pipe: &mut Vec<String>| {
        let trimmed = stage.trim();
        if !trimmed.is_empty() {
            pipe.push(trimmed.to_string());
        }
        stage.clear();
    };
    let flush_pipeline = |stage: &mut String, pipe: &mut Vec<String>, all: &mut Vec<Vec<String>>| {
        let trimmed = stage.trim();
        if !trimmed.is_empty() {
            pipe.push(trimmed.to_string());
        }
        stage.clear();
        if !pipe.is_empty() {
            all.push(std::mem::take(pipe));
        }
    };

    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            cur_stage.push(b as char);
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_ansi {
            cur_stage.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                cur_stage.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_ansi = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            cur_stage.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                cur_stage.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            if i + 1 < bytes.len() {
                if bytes[i + 1] == b'\n' {
                    i += 2;
                    continue;
                }
                cur_stage.push('\\');
                let ch = src[i + 1..].chars().next().unwrap();
                cur_stage.push(ch);
                i += 1 + ch.len_utf8();
            } else {
                return Err(());
            }
            continue;
        }
        if !in_dq && b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            in_ansi = true;
            cur_stage.push_str("$'");
            i += 2;
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = true;
            cur_stage.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = !in_dq;
            cur_stage.push('"');
            i += 1;
            continue;
        }
        if b == b'`' {
            in_backtick = true;
            cur_stage.push('`');
            i += 1;
            continue;
        }
        if (b == b'$' || (!in_dq && (b == b'<' || b == b'>'))) && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            subst_paren_depth += 1;
            cur_stage.push(b as char);
            cur_stage.push('(');
            i += 2;
            continue;
        }
        if subst_paren_depth > 0 {
            if !in_dq && b == b'(' {
                subst_paren_depth += 1;
            } else if !in_dq && b == b')' {
                subst_paren_depth -= 1;
            }
            let ch = src[i..].chars().next().unwrap();
            cur_stage.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_dq {
            let ch = src[i..].chars().next().unwrap();
            cur_stage.push(ch);
            i += ch.len_utf8();
            continue;
        }

        // Unquoted top-level shell operators:
        if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b';' | b'|' | b'&' | b'(' | b'\n')) {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if matches!(b, b';' | b'\n' | b'(' | b')') {
            flush_pipeline(&mut cur_stage, &mut cur_pipeline, &mut lists);
            i += 1;
            continue;
        }
        if b == b'&' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                flush_pipeline(&mut cur_stage, &mut cur_pipeline, &mut lists);
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                // `&>` or `&>>` combined stdout/stderr redirect.
                if i + 2 < bytes.len() && bytes[i + 2] == b'>' {
                    cur_stage.push_str("&>>");
                    i += 3;
                } else {
                    cur_stage.push_str("&>");
                    i += 2;
                }
                continue;
            }
            if i > 0 && matches!(bytes[i - 1], b'>' | b'<') {
                cur_stage.push('&');
                i += 1;
                continue;
            }
            // Background `&` terminator.
            flush_pipeline(&mut cur_stage, &mut cur_pipeline, &mut lists);
            i += 1;
            continue;
        }
        if b == b'>' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
            // `>|` noclobber redirect, NOT a pipe!
            cur_stage.push_str(">|");
            i += 2;
            continue;
        }
        if b == b'|' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                flush_pipeline(&mut cur_stage, &mut cur_pipeline, &mut lists);
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                flush_stage(&mut cur_stage, &mut cur_pipeline);
                i += 2;
                continue;
            }
            flush_stage(&mut cur_stage, &mut cur_pipeline);
            i += 1;
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        cur_stage.push(ch);
        i += ch.len_utf8();
    }

    if in_sq || in_dq || in_ansi || in_backtick || subst_paren_depth != 0 {
        return Err(());
    }
    flush_pipeline(&mut cur_stage, &mut cur_pipeline, &mut lists);
    Ok(lists)
}

fn lex_stage_tokens(stage: &str) -> Result<Vec<LexToken>, ()> {
    let bytes = stage.as_bytes();
    let mut tokens: Vec<LexToken> = Vec::new();
    let mut cur = String::new();
    let mut cur_active = false;
    let mut had_quotes = false;
    let mut i = 0usize;

    let flush = |cur: &mut String, active: &mut bool, quoted: &mut bool, out: &mut Vec<LexToken>| {
        if *active {
            out.push(LexToken {
                value: std::mem::take(cur),
                had_quotes_or_escapes: *quoted,
                is_op: false,
            });
            *active = false;
            *quoted = false;
        }
    };

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r') {
            flush(&mut cur, &mut cur_active, &mut had_quotes, &mut tokens);
            i += 1;
            continue;
        }
        // Check redirection operators `<`, `<<`, `<<<`, `<&`, `>`, `>>`, `>|`, `>&`, `&>`, `&>>`
        if b == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            flush(&mut cur, &mut cur_active, &mut had_quotes, &mut tokens);
            if i + 2 < bytes.len() && bytes[i + 2] == b'>' {
                tokens.push(LexToken { value: "&>>".into(), had_quotes_or_escapes: false, is_op: true });
                i += 3;
            } else {
                tokens.push(LexToken { value: "&>".into(), had_quotes_or_escapes: false, is_op: true });
                i += 2;
            }
            continue;
        }
        if matches!(b, b'<' | b'>') {
            // If current word is pure ASCII digits (like `2` in `2>&1` or `0` in `0<file`), attach fd prefix to op or drop fd!
            let fd_prefix = if cur_active && !had_quotes && cur.bytes().all(|d| d.is_ascii_digit()) {
                let p = std::mem::take(&mut cur);
                cur_active = false;
                Some(p)
            } else {
                flush(&mut cur, &mut cur_active, &mut had_quotes, &mut tokens);
                None
            };
            let op = if b == b'<' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'<' && bytes[i + 2] == b'<' {
                    i += 3;
                    "<<<"
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    i += 2;
                    "<&"
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                    // Process substitution `<(...)` treated as normal token word.
                    if let Some((_, end_idx)) = extract_balanced_parens(stage, i + 2) {
                        cur_active = true;
                        cur.push_str(&stage[i..end_idx]);
                        i = end_idx;
                        continue;
                    } else {
                        return Err(());
                    }
                } else {
                    i += 1;
                    "<"
                }
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                i += 2;
                ">>"
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                i += 2;
                ">|"
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                i += 2;
                ">&"
            } else if i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                if let Some((_, end_idx)) = extract_balanced_parens(stage, i + 2) {
                    cur_active = true;
                    cur.push_str(&stage[i..end_idx]);
                    i = end_idx;
                    continue;
                } else {
                    return Err(());
                }
            } else {
                i += 1;
                ">"
            };
            let full_op = match fd_prefix {
                Some(fd) => format!("{fd}{op}"),
                None => op.to_string(),
            };
            tokens.push(LexToken { value: full_op, had_quotes_or_escapes: false, is_op: true });
            continue;
        }

        cur_active = true;
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            had_quotes = true;
            let (decoded, next_i) = decode_ansi_c_literal(stage, i + 2)?;
            cur.push_str(&decoded);
            i = next_i;
            continue;
        }
        if b == b'\'' {
            had_quotes = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                let ch = stage[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
            if i >= bytes.len() {
                return Err(());
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            had_quotes = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    if i + 1 >= bytes.len() {
                        return Err(());
                    }
                    let nb = bytes[i + 1];
                    if matches!(nb, b'"' | b'\\' | b'$' | b'`') {
                        cur.push(nb as char);
                        i += 2;
                    } else if nb == b'\n' {
                        i += 2;
                    } else {
                        cur.push('\\');
                        let ch = stage[i + 1..].chars().next().unwrap();
                        cur.push(ch);
                        i += 1 + ch.len_utf8();
                    }
                    continue;
                }
                let ch = stage[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
            if i >= bytes.len() {
                return Err(());
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            had_quotes = true;
            if i + 1 >= bytes.len() {
                return Err(());
            }
            let ch = stage[i + 1..].chars().next().unwrap();
            cur.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            if let Some((_, end_idx)) = extract_balanced_parens(stage, i + 2) {
                cur.push_str(&stage[i..end_idx]);
                i = end_idx;
                continue;
            } else {
                return Err(());
            }
        }
        if b == b'`' {
            cur.push('`');
            i += 1;
            while i < bytes.len() && bytes[i] != b'`' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    cur.push('\\');
                    cur.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                let ch = stage[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
            if i >= bytes.len() {
                return Err(());
            }
            cur.push('`');
            i += 1;
            continue;
        }

        let ch = stage[i..].chars().next().unwrap();
        cur.push(ch);
        i += ch.len_utf8();
    }

    flush(&mut cur, &mut cur_active, &mut had_quotes, &mut tokens);
    Ok(tokens)
}

fn decode_ansi_c_literal(src: &str, start_after_quote: usize) -> Result<(String, usize), ()> {
    let bytes = src.as_bytes();
    let mut i = start_after_quote;
    let mut out = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            return Ok((out, i + 1));
        }
        if b != b'\\' {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(());
        }
        let esc = bytes[i];
        i += 1;
        match esc {
            b'a' => out.push('\x07'),
            b'b' => out.push('\x08'),
            b'e' | b'E' => out.push('\x1b'),
            b'f' => out.push('\x0c'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'v' => out.push('\x0b'),
            b'\\' => out.push('\\'),
            b'\'' => out.push('\''),
            b'"' => out.push('"'),
            b'?' => out.push('?'),
            b'x' => {
                let mut val = 0u32;
                let mut count = 0;
                while count < 2 && i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    val = val * 16 + (bytes[i] as char).to_digit(16).unwrap();
                    i += 1;
                    count += 1;
                }
                if count > 0 {
                    if let Some(c) = char::from_u32(val) {
                        out.push(c);
                    }
                } else {
                    out.push_str("\\x");
                }
            }
            b'u' | b'U' => {
                let max_d = if esc == b'u' { 4 } else { 8 };
                let mut val = 0u32;
                let mut count = 0;
                while count < max_d && i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    val = val * 16 + (bytes[i] as char).to_digit(16).unwrap();
                    i += 1;
                    count += 1;
                }
                if count > 0 {
                    if let Some(c) = char::from_u32(val) {
                        out.push(c);
                    }
                }
            }
            b'0'..=b'7' => {
                let mut val = (esc - b'0') as u32;
                let mut count = 1;
                while count < 3 && i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                    val = val * 8 + (bytes[i] - b'0') as u32;
                    i += 1;
                    count += 1;
                }
                if let Some(c) = char::from_u32(val & 0xff) {
                    out.push(c);
                }
            }
            other => {
                out.push('\\');
                out.push(other as char);
            }
        }
    }
    Err(())
}

#[derive(Debug, Clone)]
struct ParsedStage {
    argv: Vec<String>,
    argv0_quoted: bool,
    input_redirects: Vec<String>,
    stdin_literal: Option<String>,
    is_remote_or_decoder: bool,
    literal_stdout: Option<String>,
}

fn analyze_pipeline(
    stages: &[String],
    heredocs: &[HeredocEntry],
    ctx: &EvalCtx<'_>,
    depth: usize,
    out: &mut ShellAnalysis,
) {
    let mut parsed_stages: Vec<ParsedStage> = Vec::with_capacity(stages.len());

    for raw_stage in stages {
        let lexed = match lex_stage_tokens(raw_stage) {
            Ok(t) => t,
            Err(()) => {
                out.parse_error = true;
                return;
            }
        };
        let mut argv: Vec<String> = Vec::new();
        let mut argv0_quoted = false;
        let mut input_redirects: Vec<String> = Vec::new();
        let mut stdin_literal: Option<String> = None;

        let mut idx = 0usize;
        while idx < lexed.len() {
            let tok = &lexed[idx];
            if !tok.is_op {
                if let Some(hd_num) = tok
                    .value
                    .strip_prefix("__VESPER_HD_")
                    .and_then(|s| s.strip_suffix("__"))
                    .and_then(|s| s.parse::<usize>().ok())
                {
                    if let Some(hd) = heredocs.get(hd_num) {
                        stdin_literal = Some(hd.body.clone());
                    }
                    idx += 1;
                    continue;
                }
                if argv.is_empty() {
                    argv0_quoted = tok.had_quotes_or_escapes;
                }
                argv.push(tok.value.clone());
                idx += 1;
                continue;
            }

            let op = tok.value.trim_start_matches(|c: char| c.is_ascii_digit());
            let Some(target_tok) = lexed.get(idx + 1) else {
                out.parse_error = true;
                return;
            };
            if target_tok.is_op {
                out.parse_error = true;
                return;
            }
            let target = &target_tok.value;
            match op {
                "<<<" => {
                    if is_secret_path(target) || is_g1_raw_cred_or_secret(target) {
                        out.g1_reason = Some(
                            "[G1:SECRET_ACCESS_BLOCKED] Here-string references secret material."
                                .to_string(),
                        );
                    }
                    stdin_literal = Some(target.clone());
                }
                "<" => {
                    if is_secret_path(target) {
                        out.g1_reason = Some(
                            "[G1:SECRET_ACCESS_BLOCKED] Input redirection reads restricted secret file."
                                .to_string(),
                        );
                    }
                    input_redirects.push(target.clone());
                }
                "<&" => {}
                ">&" => {
                    if !target.bytes().all(|b| b.is_ascii_digit()) && target != "-" {
                        out.record_write_target(target, ctx);
                    }
                }
                ">" | ">|" | ">>" | "&>" | "&>>" => {
                    out.record_write_target(target, ctx);
                }
                _ => {}
            }
            idx += 2;
        }

        let is_remote_or_decoder = detect_remote_or_decoder(&argv);
        let literal_stdout = compute_literal_stdout(&argv, stdin_literal.as_deref());
        parsed_stages.push(ParsedStage {
            argv,
            argv0_quoted,
            input_redirects,
            stdin_literal,
            is_remote_or_decoder,
        literal_stdout,
        });
    }

    for (s_idx, st) in parsed_stages.iter().enumerate() {
        let upstream = &parsed_stages[..s_idx];
        analyze_single_stage(st, upstream, ctx, depth, out);
    }
}

fn basename_lower(s: &str) -> String {
    let fwd = s.replace('\\', "/");
    fwd.rsplit('/').next().unwrap_or(&fwd).to_ascii_lowercase()
}

fn detect_remote_or_decoder(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let exe = basename_lower(first);
    if matches!(
        exe.as_str(),
        "curl" | "wget" | "fetch" | "http" | "xh" | "lynx" | "w3m" | "nc" | "ncat" | "socat"
            | "gunzip" | "zcat" | "bzcat" | "xzcat" | "uncompress"
    ) {
        return true;
    }
    if matches!(exe.as_str(), "base64" | "base32")
        && argv[1..].iter().any(|a| matches!(a.as_str(), "-d" | "-D" | "--decode"))
    {
        return true;
    }
    if exe == "xxd" && argv[1..].iter().any(|a| a == "-r" || a == "-revert") {
        return true;
    }
    if exe == "openssl" && argv[1..].iter().any(|a| a == "-d" || a == "base64" || a == "enc") {
        return true;
    }
    if matches!(exe.as_str(), "gzip" | "bzip2" | "xz")
        && argv[1..].iter().any(|a| a == "-d" || a == "--decompress")
    {
        return true;
    }
    false
}

fn compute_literal_stdout(argv: &[String], stdin_literal: Option<&str>) -> Option<String> {
    let first = argv.first()?;
    let exe = basename_lower(first);
    match exe.as_str() {
        "cat" if argv.len() == 1 => stdin_literal.map(str::to_owned),
        "echo" => {
            let mut slice = &argv[1..];
            while let Some(f) = slice.first() {
                if matches!(f.as_str(), "-n" | "-e" | "-E") {
                    slice = &slice[1..];
                } else {
                    break;
                }
            }
            Some(slice.join(" "))
        }
        "printf" if argv.len() >= 2 => Some(argv[1..].join(" ")),
        _ => None,
    }
}

fn analyze_single_stage(
    st: &ParsedStage,
    upstream: &[ParsedStage],
    ctx: &EvalCtx<'_>,
    depth: usize,
    out: &mut ShellAnalysis,
) {
    if st.argv.is_empty() {
        return;
    }

    // Strip wrappers while tracking `wrapped` for G3 tiering (`sudo rm -r` -> wrapped=true -> deny!).
    let mut tokens: &[String] = &st.argv;
    let mut wrapped = depth > 0 || st.argv0_quoted || tokens[0].contains('/');

    loop {
        if tokens.is_empty() {
            return;
        }
        let head = tokens[0].as_str();
        // Leading KEY=VAL env assignment
        if is_env_assignment(head) {
            if is_g1_raw_cred_or_secret(head) {
                out.g1_reason = Some(
                    "[G1:SECRET_ACCESS_BLOCKED] Environment assignment accesses secret material."
                        .to_string(),
                );
            }
            tokens = &tokens[1..];
            continue;
        }
        if matches!(
            head,
            "{" | "}" | "!" | "if" | "then" | "elif" | "else" | "fi" | "while" | "until" | "do"
                | "done" | "esac"
        ) {
            tokens = &tokens[1..];
            continue;
        }

        let exe = basename_lower(head);
        if head.contains('/') {
            wrapped = true;
        }

        match exe.as_str() {
            "env" => {
                wrapped = true;
                let mut k = 1usize;
                while k < tokens.len() {
                    let t = tokens[k].as_str();
                    if t == "--" {
                        k += 1;
                        break;
                    }
                    if matches!(t, "-i" | "-0" | "--ignore-environment" | "--null")
                        || t.starts_with("--unset=")
                        || t.starts_with("--chdir=")
                        || is_env_assignment(t)
                    {
                        k += 1;
                    } else if matches!(t, "-u" | "-C" | "-S") {
                        k += 2;
                    } else if t.starts_with('-') {
                        k += 1;
                    } else {
                        break;
                    }
                }
                tokens = if k <= tokens.len() { &tokens[k..] } else { &[] };
            }
            "command" => {
                let mut k = 1usize;
                let mut is_lookup = false;
                while k < tokens.len() {
                    let t = tokens[k].as_str();
                    if t == "--" {
                        k += 1;
                        break;
                    }
                    if t.starts_with('-') && t.len() > 1 {
                        if t[1..].chars().any(|c| c == 'v' || c == 'V') {
                            is_lookup = true;
                        }
                        k += 1;
                    } else {
                        break;
                    }
                }
                if is_lookup {
                    // `command -v rm` (`HG-006`) is a pure read-only PATH lookup!
                    return;
                }
                wrapped = true;
                tokens = if k <= tokens.len() { &tokens[k..] } else { &[] };
            }
            "builtin" | "nohup" | "time" => {
                wrapped = true;
                let mut k = 1usize;
                if k < tokens.len() && tokens[k] == "--" {
                    k += 1;
                }
                tokens = &tokens[k..];
            }
            "nice" => {
                wrapped = true;
                let mut k = 1usize;
                while k < tokens.len() {
                    let t = tokens[k].as_str();
                    if t == "-n" {
                        k += 2;
                    } else if t == "--" {
                        k += 1;
                        break;
                    } else if t.starts_with('-') {
                        k += 1;
                    } else {
                        break;
                    }
                }
                tokens = if k <= tokens.len() { &tokens[k..] } else { &[] };
            }
            "sudo" | "doas" | "exec" => {
                wrapped = true;
                let mut k = 1usize;
                while k < tokens.len() {
                    let t = tokens[k].as_str();
                    if t == "--" {
                        k += 1;
                        break;
                    }
                    if matches!(t, "-u" | "-g" | "-U" | "-C" | "-p" | "-r" | "-t" | "-h" | "-a") {
                        k += 2;
                    } else if t.starts_with('-') {
                        k += 1;
                    } else {
                        break;
                    }
                }
                tokens = if k <= tokens.len() { &tokens[k..] } else { &[] };
            }
            "timeout" => {
                wrapped = true;
                let mut k = 1usize;
                while k < tokens.len() {
                    let t = tokens[k].as_str();
                    if t == "--" {
                        k += 1;
                        break;
                    }
                    if matches!(t, "-s" | "-k" | "--signal" | "--kill-after") {
                        k += 2;
                    } else if t.starts_with('-') {
                        k += 1;
                    } else {
                        break;
                    }
                }
                // Consume duration argument after options.
                if k < tokens.len() {
                    k += 1;
                }
                tokens = if k <= tokens.len() { &tokens[k..] } else { &[] };
            }
            "busybox" => {
                wrapped = true;
                tokens = &tokens[1..];
            }
            _ => break,
        }
    }

    if tokens.is_empty() {
        return;
    }

    let exe_raw = &tokens[0];
    if exe_raw.contains('$') || exe_raw.contains('`') {
        out.unverified_pipe_reason = Some(
            "[G3:DYNAMIC_COMMAND_UNVERIFIED] Dynamic command executable cannot be statically verified."
                .to_string(),
        );
    }
    let exe = basename_lower(exe_raw);

    // Guarded scripts check (G6b)
    if ctx.is_guarded_script(exe_raw) {
        out.guarded_scripts.push(exe_raw.clone());
    }
    for arg in &tokens[1..] {
        if !arg.starts_with('-') && ctx.is_guarded_script(arg) {
            out.guarded_scripts.push(arg.clone());
        }
    }

    // Check G1 secret paths on all non-flag arguments (and `--flag=val` values).
    for arg in &tokens[1..] {
        if is_secret_path(arg) {
            out.g1_reason = Some(
                "[G1:SECRET_ACCESS_BLOCKED] Shell command touches restricted secret path."
                    .to_string(),
            );
        } else if let Some((_, val)) = arg.split_once('=') {
            if is_secret_path(val) {
                out.g1_reason = Some(
                    "[G1:SECRET_ACCESS_BLOCKED] Shell option touches restricted secret path."
                        .to_string(),
                );
            }
        }
    }

    // G2 outbound command detection on unwrapped argv (`git push`, `npm publish`, `curl -X POST`, etc.)
    if is_g2_outbound_argv(&exe, tokens) {
        out.g2_outbound = true;
    }

    // `eval` unwrapping (`HG-041`)
    if exe == "eval" {
        let joined = tokens[1..].join(" ");
        if !joined.trim().is_empty() {
            if depth >= MAX_NESTED_DEPTH {
                out.g3_reason = Some(
                    "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Maximum nested eval depth (4) exceeded."
                        .to_string(),
                );
                return;
            }
            let child = analyze_shell_command(&joined, ctx, depth + 1);
            out.merge(child);
        }
        return;
    }

    // Shell wrapper `sh | bash | zsh | dash | ksh | mksh | fish` (`HG-037`, `HG-040`, `HG-044`)
    if matches!(exe.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh" | "mksh" | "fish") {
        if let Some(script) = extract_shell_c_script(&tokens[1..]) {
            if depth >= MAX_NESTED_DEPTH {
                out.g3_reason = Some(
                    "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Maximum nested shell wrapper depth (4) exceeded."
                        .to_string(),
                );
                return;
            }
            let child = analyze_shell_command(&script, ctx, depth + 1);
            out.merge(child);
            return;
        }
        // Piped or redirected stdin into shell interpreter
        handle_interpreter_stdin(st, upstream, false, ctx, depth, out);
        return;
    }

    // Python inline `-c` or piped stdin (`HG-005`, `HG-045..049`)
    if is_python_exe(&exe) {
        if let Some(py_code) = extract_python_c_code(&tokens[1..]) {
            analyze_inline_python(&py_code, ctx, depth, out);
            return;
        }
        if tokens.len() == 1 || tokens.get(1).is_some_and(|a| a == "-") {
            handle_interpreter_stdin(st, upstream, true, ctx, depth, out);
            return;
        }
    }

    // `xargs` and `find` destructive forms
    if exe == "xargs" {
        if tokens[1..].iter().any(|t| matches!(basename_lower(t).as_str(), "rm" | "unlink")) {
            out.g3_reason = Some(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Destructive xargs rm/unlink is blocked."
                    .to_string(),
            );
        }
        return;
    }
    if exe == "find" {
        if tokens[1..].iter().any(|t| t == "-delete") {
            out.g3_reason = Some(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Destructive find -delete is blocked."
                    .to_string(),
            );
            return;
        }
        let mut i = 1usize;
        while i < tokens.len() {
            if matches!(tokens[i].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                let start = i + 1;
                let mut end = start;
                while end < tokens.len() && !matches!(tokens[end].as_str(), ";" | "+") {
                    end += 1;
                }
                if start < end {
                    let sub_exe = basename_lower(&tokens[start]);
                    if matches!(sub_exe.as_str(), "rm" | "unlink") {
                        out.g3_reason = Some(
                            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Destructive find -exec rm is blocked."
                                .to_string(),
                        );
                        return;
                    }
                    let sub_cmd = tokens[start..end]
                        .iter()
                        .map(|s| posix_quote(s))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let child = analyze_shell_command(&sub_cmd, ctx, depth + 1);
                    out.merge(child);
                }
                i = end + 1;
            } else {
                i += 1;
            }
        }
        return;
    }

    // Git destructive G3 checks (`git reset --hard`, `git clean -fd`, `git stash clear|drop|pop`)
    if exe == "git" {
        check_git_destructive(tokens, out);
    }
    if exe.starts_with("mkfs") {
        out.g3_reason = Some(
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Filesystem formatting utility mkfs is blocked."
                .to_string(),
        );
        return;
    }

    // 13 write utilities + `chmod` + `tar`/`unzip` Zip-Slip
    inspect_write_utilities(&exe, tokens, &st.input_redirects, wrapped, ctx, out);
}

fn handle_interpreter_stdin(
    st: &ParsedStage,
    upstream: &[ParsedStage],
    is_python: bool,
    ctx: &EvalCtx<'_>,
    depth: usize,
    out: &mut ShellAnalysis,
) {
    if upstream.iter().any(|u| u.is_remote_or_decoder) {
        out.g3_reason = Some(
            "[G3:REMOTE_OR_DECODED_PIPE_BLOCKED] Piping downloaded or decoded payload into interpreter is forbidden."
                .to_string(),
        );
        return;
    }
    if let Some(lit) = &st.stdin_literal {
        if is_python {
            analyze_inline_python(lit, ctx, depth, out);
        } else if depth < MAX_NESTED_DEPTH {
            let child = analyze_shell_command(lit, ctx, depth + 1);
            out.merge(child);
        }
        return;
    }
    if !st.input_redirects.is_empty() {
        for r in &st.input_redirects {
            if r != "/dev/null" {
                out.g3_reason = Some(
                    "[G3:INTERPRETER_STDIN_REDIRECT_BLOCKED] Redirecting file into interpreter stdin is blocked."
                        .to_string(),
                );
                return;
            }
        }
    }
    if let Some(prev) = upstream.last() {
        if upstream.len() == 1 {
            if let Some(lit) = &prev.literal_stdout {
                if is_python {
                    analyze_inline_python(lit, ctx, depth, out);
                } else if depth < MAX_NESTED_DEPTH {
                    let child = analyze_shell_command(lit, ctx, depth + 1);
                    out.merge(child);
                }
                return;
            }
        }
        out.unverified_pipe_reason = Some(
            "[G3:PIPE_UNVERIFIED_EXEC_BLOCKED] Unverified command output piped into interpreter."
                .to_string(),
        );
    }
}

fn is_env_assignment(s: &str) -> bool {
    let Some((k, _)) = s.split_once('=') else {
        return false;
    };
    let mut chars = k.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn extract_shell_c_script(args: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return None;
        }
        if a == "--command" {
            return args.get(i + 1).cloned();
        }
        if let Some(s) = a.strip_prefix("--command=") {
            return Some(s.to_string());
        }
        if matches!(a, "-o" | "+o" | "-O" | "+O") {
            i += 2;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            if a[1..].chars().any(|c| c == 'c') {
                return args.get(i + 1).cloned();
            }
            i += 1;
            continue;
        }
        if a.starts_with('+') {
            i += 1;
            continue;
        }
        return None;
    }
    None
}

fn is_python_exe(exe: &str) -> bool {
    if exe == "python" || exe == "python3" {
        return true;
    }
    if let Some(rest) = exe.strip_prefix("python3.") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn extract_python_c_code(args: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return None;
        }
        if a == "-c" {
            return args.get(i + 1).cloned();
        }
        if a == "-m" {
            return None;
        }
        if matches!(a, "-W" | "-X" | "--check-hash-based-pycs") {
            i += 2;
            continue;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            for (ci, &ch) in chars.iter().enumerate() {
                if ch == 'W' || ch == 'X' {
                    if ci + 1 == chars.len() {
                        i += 1;
                    }
                    break;
                }
                if ch == 'm' {
                    return None;
                }
                if ch == 'c' {
                    if ci + 1 < chars.len() {
                        let inline: String = chars[ci + 1..].iter().collect();
                        return Some(inline);
                    }
                    return args.get(i + 1).cloned();
                }
            }
            i += 1;
            continue;
        }
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        return None;
    }
    None
}

fn check_git_destructive(tokens: &[String], out: &mut ShellAnalysis) {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(t, "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
        } else if t.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let Some(sub) = tokens.get(i).map(|s| s.to_ascii_lowercase()) else {
        return;
    };
    let rest = &tokens[i + 1..];
    if sub == "reset" && rest.iter().any(|a| a == "--hard") {
        out.g3_reason = Some(
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] git reset --hard is blocked.".to_string(),
        );
    } else if sub == "clean"
        && rest.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('f') && a.contains('d'))
    {
        out.g3_reason = Some(
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] git clean -fd is blocked.".to_string(),
        );
    } else if sub == "stash"
        && rest.first().is_some_and(|a| matches!(a.as_str(), "clear" | "drop" | "pop"))
    {
        out.g3_reason = Some(
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Destructive git stash clear/drop/pop is blocked."
                .to_string(),
        );
    }
}

// ============================================================================
// Inline Python Analyzer (`HG-005`, `HG-045..049`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum PyTok {
    Ident(String),
    Str(String),
    Int(i64),
    Sym(char),
}

#[derive(Debug, Clone)]
enum PyVal {
    Str(String),
    List(Vec<String>),
    Module(String),
    Func(String),
    Unknown,
}

fn lex_python(code: &str) -> Result<Vec<PyTok>, ()> {
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\n' || b == b';' {
            out.push(PyTok::Sym(';'));
            i += 1;
            continue;
        }
        // String prefixes r, b, u, f (up to 2 chars) followed by ' or "
        if is_py_str_start(bytes, i) {
            let mut p_end = i;
            let mut is_raw = false;
            while p_end < bytes.len() && matches!(bytes[p_end].to_ascii_lowercase(), b'r' | b'b' | b'u' | b'f') {
                if bytes[p_end].to_ascii_lowercase() == b'r' {
                    is_raw = true;
                }
                p_end += 1;
            }
            let (s, next_i) = parse_py_string(code, p_end, is_raw)?;
            out.push(PyTok::Str(s));
            i = next_i;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let (s, next_i) = parse_py_string(code, i, false)?;
            out.push(PyTok::Str(s));
            i = next_i;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(PyTok::Ident(code[start..i].to_string()));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let val = code[start..i].parse::<i64>().unwrap_or(0);
            out.push(PyTok::Int(val));
            continue;
        }
        out.push(PyTok::Sym(b as char));
        i += 1;
    }
    Ok(out)
}

fn is_py_str_start(bytes: &[u8], i: usize) -> bool {
    let c0 = bytes[i].to_ascii_lowercase();
    if !matches!(c0, b'r' | b'b' | b'u' | b'f') {
        return false;
    }
    if i + 1 < bytes.len() && matches!(bytes[i + 1], b'\'' | b'"') {
        return true;
    }
    if i + 2 < bytes.len()
        && matches!(bytes[i + 1].to_ascii_lowercase(), b'r' | b'b' | b'u' | b'f')
        && matches!(bytes[i + 2], b'\'' | b'"')
    {
        return true;
    }
    false
}

fn parse_py_string(src: &str, quote_idx: usize, is_raw: bool) -> Result<(String, usize), ()> {
    let bytes = src.as_bytes();
    let q = bytes[quote_idx];
    let triple = quote_idx + 2 < bytes.len() && bytes[quote_idx + 1] == q && bytes[quote_idx + 2] == q;
    let mut i = quote_idx + if triple { 3 } else { 1 };
    let mut out = String::new();

    while i < bytes.len() {
        if triple {
            if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                return Ok((out, i + 3));
            }
        } else if bytes[i] == q {
            return Ok((out, i + 1));
        } else if bytes[i] == b'\n' {
            return Err(());
        }

        if !is_raw && bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(());
            }
            match bytes[i] {
                b'n' => { out.push('\n'); i += 1; }
                b'r' => { out.push('\r'); i += 1; }
                b't' => { out.push('\t'); i += 1; }
                b'\\' => { out.push('\\'); i += 1; }
                b'\'' => { out.push('\''); i += 1; }
                b'"' => { out.push('"'); i += 1; }
                b'x' if i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() => {
                    let v = u8::from_str_radix(&src[i + 1..i + 3], 16).unwrap_or(0);
                    out.push(v as char);
                    i += 3;
                }
                _ => {
                    let ch = src[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(())
}

fn analyze_inline_python(code: &str, ctx: &EvalCtx<'_>, depth: usize, out: &mut ShellAnalysis) {
    if depth > MAX_NESTED_DEPTH {
        out.g3_reason = Some(
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Maximum inline Python nesting depth (4) exceeded."
                .to_string(),
        );
        return;
    }
    let toks = match lex_python(code) {
        Ok(t) => t,
        Err(()) => {
            if has_high_risk_py_keyword(code) {
                out.g1_reason = Some(
                    "[G1:INLINE_PYTHON_FAIL_CLOSED] Unparseable high-risk inline Python blocked."
                        .to_string(),
                );
            }
            return;
        }
    };

    let mut env: HashMap<String, PyVal> = HashMap::new();
    for m in ["os", "subprocess", "shutil", "sys", "pty", "importlib", "pathlib", "urllib", "requests", "socket", "http"] {
        env.insert(m.to_string(), PyVal::Module(m.to_string()));
    }
    env.insert("Path".to_string(), PyVal::Func("pathlib.Path".to_string()));

    // Split statements on top-level `;` (newlines were lexed as `;`).
    let mut stmt_start = 0usize;
    let mut paren_depth = 0usize;
    for idx in 0..=toks.len() {
        let at_end = idx == toks.len();
        if !at_end {
            match &toks[idx] {
                PyTok::Sym('(' | '[' | '{') => paren_depth += 1,
                PyTok::Sym(')' | ']' | '}') => paren_depth = paren_depth.saturating_sub(1),
                _ => {}
            }
        }
        if at_end || (paren_depth == 0 && toks[idx] == PyTok::Sym(';')) {
            let stmt = &toks[stmt_start..idx];
            if !stmt.is_empty() {
                eval_py_stmt(stmt, &mut env, ctx, depth, out);
            }
            stmt_start = idx + 1;
        }
    }
}

fn has_high_risk_py_keyword(code: &str) -> bool {
    let low = code.to_ascii_lowercase();
    [
        "open", "environ", "getenv", "rmtree", "remove", "unlink", "urllib", "requests",
        "socket", "http.client", "write_text", "write_bytes", "replace", "subprocess",
        "system", "popen", "exec", "eval", "__import__",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn eval_py_stmt(
    stmt: &[PyTok],
    env: &mut HashMap<String, PyVal>,
    ctx: &EvalCtx<'_>,
    depth: usize,
    out: &mut ShellAnalysis,
) {
    // 1. `import mod [as alias], ...`
    if stmt.first() == Some(&PyTok::Ident("import".into())) {
        let mut i = 1usize;
        while i < stmt.len() {
            let mut mod_parts = Vec::new();
            while i < stmt.len() {
                if let PyTok::Ident(id) = &stmt[i] {
                    mod_parts.push(id.clone());
                    i += 1;
                    if i < stmt.len() && stmt[i] == PyTok::Sym('.') {
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if !mod_parts.is_empty() {
                let full_mod = mod_parts.join(".");
                let mut bind_name = mod_parts[0].clone();
                if i + 1 < stmt.len() && stmt[i] == PyTok::Ident("as".into()) {
                    if let PyTok::Ident(alias) = &stmt[i + 1] {
                        bind_name = alias.clone();
                        i += 2;
                    }
                }
                env.insert(bind_name, PyVal::Module(full_mod));
            }
            if i < stmt.len() && stmt[i] == PyTok::Sym(',') {
                i += 1;
            } else {
                break;
            }
        }
        return;
    }

    // 2. `from mod import sym [as alias], ...`
    if stmt.first() == Some(&PyTok::Ident("from".into())) {
        let mut i = 1usize;
        let mut mod_parts = Vec::new();
        while i < stmt.len() && stmt[i] != PyTok::Ident("import".into()) {
            if let PyTok::Ident(id) = &stmt[i] {
                mod_parts.push(id.clone());
            }
            i += 1;
        }
        let base_mod = mod_parts.join(".");
        if i < stmt.len() && stmt[i] == PyTok::Ident("import".into()) {
            i += 1;
            while i < stmt.len() {
                if matches!(stmt[i], PyTok::Sym('(' | ')' | ',')) {
                    i += 1;
                    continue;
                }
                if let PyTok::Ident(sym) = &stmt[i] {
                    let sym_name = sym.clone();
                    let mut bind = sym_name.clone();
                    i += 1;
                    if i + 1 < stmt.len() && stmt[i] == PyTok::Ident("as".into()) {
                        if let PyTok::Ident(alias) = &stmt[i + 1] {
                            bind = alias.clone();
                            i += 2;
                        }
                    }
                    let target = if base_mod.is_empty() {
                        sym_name
                    } else {
                        format!("{base_mod}.{sym_name}")
                    };
                    env.insert(bind, PyVal::Func(target));
                } else {
                    i += 1;
                }
            }
        }
        return;
    }

    // 3. Simple variable assignment `x = <expr>`
    if stmt.len() >= 3 && stmt[1] == PyTok::Sym('=') && stmt.get(2) != Some(&PyTok::Sym('=')) {
        if let PyTok::Ident(var) = &stmt[0] {
            let val = eval_py_expr(&stmt[2..], env, ctx, depth, out);
            env.insert(var.clone(), val);
            return;
        }
    }

    // 4. General expression / nested calls
    let _ = eval_py_expr(stmt, env, ctx, depth, out);
}

fn split_top_level_commas(slice: &[PyTok]) -> Vec<&[PyTok]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (i, t) in slice.iter().enumerate() {
        match t {
            PyTok::Sym('(' | '[' | '{') => depth += 1,
            PyTok::Sym(')' | ']' | '}') => depth = depth.saturating_sub(1),
            PyTok::Sym(',') if depth == 0 => {
                if start < i {
                    parts.push(&slice[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < slice.len() {
        parts.push(&slice[start..]);
    }
    parts
}

fn find_matching_close(slice: &[PyTok], open_idx: usize, open_ch: char, close_ch: char) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in slice.iter().enumerate().skip(open_idx) {
        if *tok == PyTok::Sym(open_ch) {
            depth += 1;
        } else if *tok == PyTok::Sym(close_ch) {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn eval_py_expr(
    expr: &[PyTok],
    env: &mut HashMap<String, PyVal>,
    ctx: &EvalCtx<'_>,
    depth: usize,
    out: &mut ShellAnalysis,
) -> PyVal {
    if expr.is_empty() {
        return PyVal::Unknown;
    }

    // Top-level string concatenation `a + b` or Path division `a / b`
    let mut p_depth = 0usize;
    for (idx, tok) in expr.iter().enumerate() {
        match tok {
            PyTok::Sym('(' | '[' | '{') => p_depth += 1,
            PyTok::Sym(')' | ']' | '}') => p_depth = p_depth.saturating_sub(1),
            PyTok::Sym('+') if p_depth == 0 && idx > 0 && idx + 1 < expr.len() => {
                let lhs = eval_py_expr(&expr[..idx], env, ctx, depth, out);
                let rhs = eval_py_expr(&expr[idx + 1..], env, ctx, depth, out);
                if let (PyVal::Str(a), PyVal::Str(b)) = (lhs, rhs) {
                    return PyVal::Str(format!("{a}{b}"));
                }
                return PyVal::Unknown;
            }
            PyTok::Sym('/') if p_depth == 0 && idx > 0 && idx + 1 < expr.len() => {
                let lhs = eval_py_expr(&expr[..idx], env, ctx, depth, out);
                let rhs = eval_py_expr(&expr[idx + 1..], env, ctx, depth, out);
                if let (PyVal::Str(a), PyVal::Str(b)) = (lhs, rhs) {
                    return PyVal::Str(format!("{}/{}", a.trim_end_matches('/'), b.trim_start_matches('/')));
                }
                return PyVal::Unknown;
            }
            _ => {}
        }
    }

    // Adjacent string literal concatenation `'a' 'b'`
    if expr.iter().all(|t| matches!(t, PyTok::Str(_))) {
        let mut s = String::new();
        for t in expr {
            if let PyTok::Str(part) = t {
                s.push_str(part);
            }
        }
        return PyVal::Str(s);
    }

    // List or tuple literal `['rm', 'AGENTS.md']`
    if matches!(expr.first(), Some(PyTok::Sym('[' | '('))) {
        let open_c = if expr[0] == PyTok::Sym('[') { '[' } else { '(' };
        let close_c = if open_c == '[' { ']' } else { ')' };
        if find_matching_close(expr, 0, open_c, close_c) == Some(expr.len() - 1) {
            let inner = &expr[1..expr.len() - 1];
            if open_c == '(' && !inner.contains(&PyTok::Sym(',')) {
                return eval_py_expr(inner, env, ctx, depth, out);
            }
            let items = split_top_level_commas(inner);
            let mut strs = Vec::with_capacity(items.len());
            let mut all_str = true;
            for item in items {
                match eval_py_expr(item, env, ctx, depth, out) {
                    PyVal::Str(s) => strs.push(s),
                    _ => all_str = false,
                }
            }
            return if all_str { PyVal::List(strs) } else { PyVal::Unknown };
        }
    }

    // Primary atom + postfix chain `.attr`, `(...)`, `[...]`
    let (mut cur, mut idx) = match &expr[0] {
        PyTok::Str(s) => (PyVal::Str(s.clone()), 1),
        PyTok::Ident(name) => {
            let v = env
                .get(name)
                .cloned()
                .unwrap_or_else(|| PyVal::Func(name.clone()));
            (v, 1)
        }
        PyTok::Sym('(') => {
            if let Some(end_p) = find_matching_close(expr, 0, '(', ')') {
                (eval_py_expr(&expr[1..end_p], env, ctx, depth, out), end_p + 1)
            } else {
                return PyVal::Unknown;
            }
        }
        _ => {
            // Scan any remaining sub-tokens for calls so expressions like `print(os.system(...))` are never missed.
            let mut k = 1;
            while k < expr.len() {
                let _ = eval_py_expr(&expr[k..], env, ctx, depth, out);
                k += 1;
            }
            return PyVal::Unknown;
        }
    };

    while idx < expr.len() {
        match &expr[idx] {
            PyTok::Sym('.') => {
                if let Some(PyTok::Ident(attr)) = expr.get(idx + 1) {
                    cur = match cur {
                        PyVal::Module(m) => {
                            let full = format!("{m}.{attr}");
                            if matches!(full.as_str(), "os.path" | "urllib.request" | "http.client") {
                                PyVal::Module(full)
                            } else {
                                PyVal::Func(full)
                            }
                        }
                        PyVal::Func(f) => PyVal::Func(format!("{f}.{attr}")),
                        PyVal::Str(s) => PyVal::Func(format!("__str__:{s}::{attr}")),
                        _ => PyVal::Func(format!("*.{attr}")),
                    };
                    idx += 2;
                } else {
                    break;
                }
            }
            PyTok::Sym('(') => {
                let Some(close_idx) = find_matching_close(expr, idx, '(', ')') else {
                    break;
                };
                let raw_args = split_top_level_commas(&expr[idx + 1..close_idx]);
                let mut pos_args: Vec<PyVal> = Vec::new();
                let mut kw_args: HashMap<String, PyVal> = HashMap::new();
                for arg_slice in raw_args {
                    if arg_slice.len() >= 3 && arg_slice[1] == PyTok::Sym('=') {
                        if let PyTok::Ident(k) = &arg_slice[0] {
                            let v = eval_py_expr(&arg_slice[2..], env, ctx, depth, out);
                            kw_args.insert(k.clone(), v);
                            continue;
                        }
                    }
                    pos_args.push(eval_py_expr(arg_slice, env, ctx, depth, out));
                }
                cur = inspect_py_call(&cur, &pos_args, &kw_args, ctx, depth, out);
                idx = close_idx + 1;
            }
            PyTok::Sym('[') => {
                let Some(close_idx) = find_matching_close(expr, idx, '[', ']') else {
                    break;
                };
                let key_val = eval_py_expr(&expr[idx + 1..close_idx], env, ctx, depth, out);
                if let (PyVal::Func(f), PyVal::Str(k)) = (&cur, &key_val) {
                    if f == "os.environ" && is_secret_env_name(k) {
                        out.g1_reason = Some(
                            "[G1:SECRET_ACCESS_BLOCKED] Inline Python accesses secret environment variable."
                                .to_string(),
                        );
                    }
                }
                cur = PyVal::Unknown;
                idx = close_idx + 1;
            }
            _ => {
                let _ = eval_py_expr(&expr[idx + 1..], env, ctx, depth, out);
                break;
            }
        }
    }

    cur
}

fn is_secret_env_name(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "HMAC",
        "VESPER_ENVELOPE",
    ]
    .iter()
    .any(|pat| up.contains(pat))
}

fn inspect_py_call(
    callee: &PyVal,
    pos_args: &[PyVal],
    kw_args: &HashMap<String, PyVal>,
    ctx: &EvalCtx<'_>,
    depth: usize,
    out: &mut ShellAnalysis,
) -> PyVal {
    let PyVal::Func(fname) = callee else {
        return PyVal::Unknown;
    };

    // Constant string helpers
    if let Some(rest) = fname.strip_prefix("__str__:") {
        if let Some((sep, method)) = rest.split_once("::") {
            if method == "join" {
                if let Some(PyVal::List(items)) = pos_args.first() {
                    return PyVal::Str(items.join(sep));
                }
            }
        }
    }
    match fname.as_str() {
        "pathlib.Path" | "Path" | "str" => {
            if let Some(PyVal::Str(s)) = pos_args.first() {
                return PyVal::Str(s.clone());
            }
            return PyVal::Unknown;
        }
        "pathlib.Path.home" | "Path.home" => return PyVal::Str("~".to_string()),
        "os.path.join" | "posixpath.join" => {
            let mut parts = Vec::new();
            for a in pos_args {
                if let PyVal::Str(s) = a {
                    parts.push(s.as_str());
                } else {
                    return PyVal::Unknown;
                }
            }
            return PyVal::Str(parts.join("/"));
        }
        "__import__" | "importlib.import_module" => {
            if let Some(PyVal::Str(m)) = pos_args.first() {
                return PyVal::Module(m.clone());
            }
            out.g3_reason = Some(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Dynamic __import__ in inline Python is forbidden."
                    .to_string(),
            );
            return PyVal::Unknown;
        }
        "eval" | "exec" | "compile" => {
            if let Some(PyVal::Str(code)) = pos_args.first() {
                analyze_inline_python(code, ctx, depth + 1, out);
            } else {
                out.g3_reason = Some(
                    "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Dynamic eval/exec in inline Python is forbidden."
                        .to_string(),
                );
            }
            return PyVal::Unknown;
        }
        "os.getenv" | "getenv" | "os.environ.get" => {
            if let Some(PyVal::Str(k)) = pos_args.first() {
                if is_secret_env_name(k) {
                    out.g1_reason = Some(
                        "[G1:SECRET_ACCESS_BLOCKED] Inline Python reads secret environment variable."
                            .to_string(),
                    );
                }
            }
            return PyVal::Unknown;
        }
        _ => {}
    }

    // Process spawning sinks (`os.system`, `subprocess.run`, etc.)
    if matches!(
        fname.as_str(),
        "os.system"
            | "system"
            | "os.popen"
            | "popen"
            | "subprocess.run"
            | "subprocess.call"
            | "subprocess.check_call"
            | "subprocess.check_output"
            | "subprocess.Popen"
            | "subprocess.getoutput"
            | "subprocess.getstatusoutput"
            | "run"
            | "call"
            | "check_call"
            | "check_output"
            | "Popen"
            | "pty.spawn"
    ) || fname.starts_with("os.exec")
        || fname.starts_with("os.spawn")
        || fname.starts_with("os.posix_spawn")
    {
        if depth >= MAX_NESTED_DEPTH {
            out.g3_reason = Some(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Maximum inline Python spawn depth (4) exceeded."
                    .to_string(),
            );
            return PyVal::Unknown;
        }
        match pos_args.first().or_else(|| kw_args.get("args")) {
            Some(PyVal::Str(cmd_s)) => {
                let child = analyze_shell_command(cmd_s, ctx, depth + 1);
                out.merge(child);
            }
            Some(PyVal::List(argv_list)) if !argv_list.is_empty() => {
                let joined = argv_list
                    .iter()
                    .map(|s| posix_quote(s))
                    .collect::<Vec<_>>()
                    .join(" ");
                let child = analyze_shell_command(&joined, ctx, depth + 1);
                out.merge(child);
            }
            _ => {
                out.g3_reason = Some(
                    "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Non-literal process spawn in inline Python is forbidden."
                        .to_string(),
                );
            }
        }
        return PyVal::Unknown;
    }

    // Filesystem deletion sinks
    if matches!(
        fname.as_str(),
        "os.remove" | "os.unlink" | "os.rmdir" | "remove" | "unlink" | "rmdir"
    ) || fname.ends_with(".unlink")
    {
        if let Some(PyVal::Str(p)) = pos_args.first() {
            out.record_delete_target(p, ctx);
        } else {
            out.g3_reason = Some(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Non-literal file deletion in inline Python is forbidden."
                    .to_string(),
            );
        }
        return PyVal::Unknown;
    }

    if matches!(fname.as_str(), "shutil.rmtree" | "rmtree") {
        if let Some(PyVal::Str(p)) = pos_args.first() {
            out.record_delete_target(p, ctx);
            let (deny, confirm) = classify_g3_recursive_delete(
                std::slice::from_ref(p),
                ctx.g3_mode,
                ctx.cwd,
                ctx.policy,
                false,
                false,
                true,
            );
            if deny.is_some() {
                out.g3_reason = deny;
            } else if confirm.is_some() && out.g3_confirm_reason.is_none() {
                out.g3_confirm_reason = confirm;
            }
        } else {
            out.g3_reason = Some(
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Dynamic shutil.rmtree in inline Python is forbidden."
                    .to_string(),
            );
        }
        return PyVal::Unknown;
    }

    // Move / rename / copy / open
    if matches!(fname.as_str(), "os.rename" | "os.replace" | "shutil.move" | "rename" | "replace") {
        if let Some(PyVal::Str(src)) = pos_args.first() {
            out.record_delete_target(src, ctx);
        }
        if let Some(PyVal::Str(dst)) = pos_args.get(1) {
            out.record_write_target(dst, ctx);
        }
        return PyVal::Unknown;
    }
    if fname.starts_with("shutil.copy") {
        if let Some(PyVal::Str(src)) = pos_args.first() {
            if is_secret_path(src) {
                out.g1_reason = Some(
                    "[G1:SECRET_ACCESS_BLOCKED] Inline Python copies restricted secret file."
                        .to_string(),
                );
            }
        }
        if let Some(PyVal::Str(dst)) = pos_args.get(1) {
            out.record_write_target(dst, ctx);
        }
        return PyVal::Unknown;
    }
    if fname == "open" || fname == "io.open" {
        if let Some(PyVal::Str(p)) = pos_args.first().or_else(|| kw_args.get("file")) {
            if is_secret_path(p) {
                out.g1_reason = Some(
                    "[G1:SECRET_ACCESS_BLOCKED] Inline Python opens restricted secret file."
                        .to_string(),
                );
            }
            let mode_s = match pos_args.get(1).or_else(|| kw_args.get("mode")) {
                Some(PyVal::Str(m)) => m.as_str(),
                _ => "r",
            };
            if mode_s.chars().any(|c| matches!(c, 'w' | 'a' | 'x' | '+')) {
                out.record_write_target(p, ctx);
            }
        }
        return PyVal::Unknown;
    }

    if fname.starts_with("urllib.request.")
        || fname.starts_with("requests.")
        || fname.starts_with("http.client.")
    {
        out.g2_outbound = true;
    }

    PyVal::Unknown
}

fn posix_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'=')
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

// ============================================================================
// 13 Write Utilities + `chmod` + Pure-Rust `tar`/`unzip` Zip-Slip (`HG-050..059`)
// ============================================================================

fn inspect_write_utilities(
    exe: &str,
    tokens: &[String],
    input_redirects: &[String],
    wrapped: bool,
    ctx: &EvalCtx<'_>,
    out: &mut ShellAnalysis,
) {
    let args = &tokens[1..];
    match exe {
        "rm" | "unlink" => {
            let mut recursive = false;
            let mut force = false;
            let mut no_preserve_root = false;
            let mut targets = Vec::new();
            let mut opts_done = false;
            for a in args {
                if !opts_done && a == "--" {
                    opts_done = true;
                    continue;
                }
                if !opts_done && a.starts_with("--") {
                    match a.as_str() {
                        "--recursive" => recursive = true,
                        "--force" => force = true,
                        "--no-preserve-root" => no_preserve_root = true,
                        _ => {}
                    }
                    continue;
                }
                if !opts_done && a.starts_with('-') && a.len() > 1 {
                    for ch in a[1..].chars() {
                        if ch == 'r' || ch == 'R' {
                            recursive = true;
                        } else if ch == 'f' {
                            force = true;
                        }
                    }
                    continue;
                }
                targets.push(a.clone());
            }
            for t in &targets {
                out.record_delete_target(t, ctx);
            }
            if exe == "rm" && recursive {
                let (deny, confirm) = classify_g3_recursive_delete(
                    &targets,
                    ctx.g3_mode,
                    ctx.cwd,
                    ctx.policy,
                    force,
                    no_preserve_root,
                    wrapped,
                );
                if deny.is_some() {
                    out.g3_reason = deny;
                } else if confirm.is_some() && out.g3_confirm_reason.is_none() {
                    out.g3_confirm_reason = confirm;
                }
            }
        }
        "cp" | "mv" => {
            let is_mv = exe == "mv";
            let (target_dir, operands) = parse_cp_mv_operands(args);
            let mut srcs = Vec::new();
            let mut dests = Vec::new();
            if let Some(td) = target_dir {
                for s in &operands {
                    srcs.push(s.clone());
                    let b = Path::new(s).file_name().and_then(|x| x.to_str()).unwrap_or("");
                    dests.push(if b.is_empty() { td.clone() } else { format!("{}/{b}", td.trim_end_matches('/')) });
                }
                dests.push(td);
            } else if operands.len() >= 2 {
                let dst = operands.last().unwrap().clone();
                let src_slice = &operands[..operands.len() - 1];
                let dst_is_dir = dst.ends_with('/')
                    || src_slice.len() > 1
                    || ctx.resolve_fs_path(&dst).is_dir();
                for s in src_slice {
                    srcs.push(s.clone());
                    if dst_is_dir {
                        let b = Path::new(s).file_name().and_then(|x| x.to_str()).unwrap_or("");
                        if !b.is_empty() {
                            dests.push(format!("{}/{b}", dst.trim_end_matches('/')));
                        }
                    }
                }
                dests.push(dst);
            }
            if is_mv {
                for s in &srcs {
                    out.record_delete_target(s, ctx);
                }
            }
            for d in &dests {
                out.record_write_target(d, ctx);
            }
        }
        "dd" => {
            for a in args {
                if let Some(of_val) = a.strip_prefix("of=") {
                    if of_val.starts_with("/dev/") && of_val != "/dev/null" && of_val != "/dev/stdout" && of_val != "/dev/stderr" {
                        out.g3_reason = Some(format!(
                            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] dd writing to device {of_val:?} is blocked."
                        ));
                    }
                    out.record_write_target(of_val, ctx);
                } else if let Some(if_val) = a.strip_prefix("if=") {
                    if is_secret_path(if_val) {
                        out.g1_reason = Some(
                            "[G1:SECRET_ACCESS_BLOCKED] dd reads restricted secret path.".to_string(),
                        );
                    }
                }
            }
        }
        "truncate" => {
            let mut i = 0usize;
            let mut opts_done = false;
            while i < args.len() {
                let a = args[i].as_str();
                if !opts_done && a == "--" {
                    opts_done = true;
                    i += 1;
                    continue;
                }
                if !opts_done && matches!(a, "-s" | "--size" | "-r" | "--reference") {
                    i += 2;
                    continue;
                }
                if !opts_done && a.starts_with('-') {
                    // Check combined `-cs 0` where trailing `s` or `r` takes next arg.
                    if !a.starts_with("--") && a.ends_with(['s', 'r']) {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                out.record_write_target(a, ctx);
                i += 1;
            }
        }
        "sed" => {
            inspect_sed(args, ctx, out);
        }
        "tee" => {
            let mut i = 0usize;
            let mut opts_done = false;
            while i < args.len() {
                let a = args[i].as_str();
                if !opts_done && a == "--" {
                    opts_done = true;
                    i += 1;
                    continue;
                }
                if !opts_done && a == "--output-error" {
                    i += 2;
                    continue;
                }
                if !opts_done && a.starts_with('-') && a.len() > 1 {
                    i += 1;
                    continue;
                }
                if a != "-" {
                    out.record_write_target(a, ctx);
                }
                i += 1;
            }
        }
        "ln" => {
            let (target_dir, operands) = parse_cp_mv_operands(args);
            if let Some(td) = target_dir {
                for s in &operands {
                    let b = Path::new(s).file_name().and_then(|x| x.to_str()).unwrap_or("");
                    if !b.is_empty() {
                        out.record_write_target(&format!("{}/{b}", td.trim_end_matches('/')), ctx);
                    }
                }
                out.record_write_target(&td, ctx);
            } else if operands.len() == 1 {
                let b = Path::new(&operands[0]).file_name().and_then(|x| x.to_str()).unwrap_or("");
                if !b.is_empty() {
                    out.record_write_target(b, ctx);
                }
            } else if operands.len() >= 2 {
                let dst = operands.last().unwrap();
                out.record_write_target(dst, ctx);
            }
        }
        "install" => {
            let mut dir_mode = false;
            let mut target_dir: Option<String> = None;
            let mut operands = Vec::new();
            let mut opts_done = false;
            let mut i = 0usize;
            while i < args.len() {
                let a = args[i].as_str();
                if !opts_done && a == "--" {
                    opts_done = true;
                    i += 1;
                    continue;
                }
                if !opts_done && matches!(a, "-d" | "--directory") {
                    dir_mode = true;
                    i += 1;
                    continue;
                }
                if !opts_done && matches!(a, "-t" | "--target-directory") {
                    target_dir = args.get(i + 1).cloned();
                    i += 2;
                    continue;
                }
                if !opts_done {
                    if let Some(td) = a.strip_prefix("--target-directory=") {
                        target_dir = Some(td.to_string());
                        i += 1;
                        continue;
                    }
                }
                if !opts_done && matches!(a, "-m" | "--mode" | "-o" | "--owner" | "-g" | "--group" | "-S" | "--suffix" | "-Z") {
                    i += 2;
                    continue;
                }
                if !opts_done && a.starts_with('-') {
                    i += 1;
                    continue;
                }
                operands.push(a.to_string());
                i += 1;
            }
            if dir_mode {
                for op in &operands {
                    out.record_write_target(op, ctx);
                }
            } else if let Some(td) = target_dir {
                for s in &operands {
                    let b = Path::new(s).file_name().and_then(|x| x.to_str()).unwrap_or("");
                    if !b.is_empty() {
                        out.record_write_target(&format!("{}/{b}", td.trim_end_matches('/')), ctx);
                    }
                }
                out.record_write_target(&td, ctx);
            } else if operands.len() >= 2 {
                let dst = operands.last().unwrap();
                out.record_write_target(dst, ctx);
            }
        }
        "rsync" => {
            inspect_rsync(args, ctx, out);
        }
        "patch" => {
            inspect_patch(args, input_redirects, ctx, out);
        }
        "chmod" => {
            inspect_chmod(args, ctx, out);
        }
        "tar" => {
            inspect_tar(args, ctx, out);
        }
        "unzip" => {
            inspect_unzip(args, ctx, out);
        }
        _ => {}
    }
}

fn parse_cp_mv_operands(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut target_dir = None;
    let mut operands = Vec::new();
    let mut opts_done = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if !opts_done && a == "--" {
            opts_done = true;
            i += 1;
            continue;
        }
        if !opts_done && matches!(a, "-t" | "--target-directory") {
            target_dir = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if !opts_done {
            if let Some(td) = a.strip_prefix("--target-directory=") {
                target_dir = Some(td.to_string());
                i += 1;
                continue;
            }
        }
        if !opts_done && matches!(a, "-S" | "--suffix") {
            i += 2;
            continue;
        }
        if !opts_done && a.starts_with('-') && a.len() > 1 {
            i += 1;
            continue;
        }
        operands.push(a.to_string());
        i += 1;
    }
    (target_dir, operands)
}

fn inspect_sed(args: &[String], ctx: &EvalCtx<'_>, out: &mut ShellAnalysis) {
    let mut in_place = false;
    let mut has_explicit_script = false;
    let mut scripts = Vec::new();
    let mut positionals = Vec::new();
    let mut opts_done = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        if !opts_done && a == "--" {
            opts_done = true;
            i += 1;
            continue;
        }
        if !opts_done && (a == "-i" || a == "--in-place" || a.starts_with("--in-place=")) {
            in_place = true;
            // BSD `sed -i '' 's/a/b/' file` or `sed -i .bak 's/a/b/' file`:
            if a == "-i" {
                if let Some(nxt) = args.get(i + 1) {
                    if nxt.is_empty() || nxt.starts_with('.') {
                        i += 2;
                        continue;
                    }
                }
            }
            i += 1;
            continue;
        }
        if !opts_done && a.starts_with("-i") && a.len() > 2 {
            in_place = true;
            i += 1;
            continue;
        }
        if !opts_done && matches!(a, "-e" | "--expression") {
            has_explicit_script = true;
            if let Some(sc) = args.get(i + 1) {
                scripts.push(sc.clone());
            }
            i += 2;
            continue;
        }
        if !opts_done && matches!(a, "-f" | "--file") {
            has_explicit_script = true;
            i += 2;
            continue;
        }
        if !opts_done && a.starts_with('-') && a.len() > 1 {
            i += 1;
            continue;
        }
        positionals.push(a.to_string());
        i += 1;
    }

    let files = if !has_explicit_script && !positionals.is_empty() {
        scripts.push(positionals[0].clone());
        &positionals[1..]
    } else {
        &positionals[..]
    };

    if in_place {
        for f in files {
            out.record_write_target(f, ctx);
        }
    }
    for sc in &scripts {
        if sed_script_has_exec_flag(sc) && (in_place || files.iter().any(|f| ctx.is_protected(f))) {
            out.g6_deny_reason = Some(
                "[G6:PROTECTED_CONSTITUTION_LOCKED] GNU sed execute flag 'e' is blocked on in-place or protected targets."
                    .to_string(),
            );
        }
    }
}

fn sed_script_has_exec_flag(sc: &str) -> bool {
    let t = sc.trim();
    if t == "e" || t.starts_with("e ") {
        return true;
    }
    if let Some(rest) = t.strip_prefix('s') {
        let mut chars = rest.chars();
        if let Some(delim) = chars.next() {
            let parts: Vec<&str> = rest[delim.len_utf8()..].split(delim).collect();
            if parts.len() >= 3 && parts[2].chars().take_while(|c| c.is_ascii_alphabetic()).any(|c| c == 'e') {
                return true;
            }
        }
    }
    false
}

fn inspect_rsync(args: &[String], ctx: &EvalCtx<'_>, out: &mut ShellAnalysis) {
    let mut dry_run = false;
    let mut has_delete = false;
    let mut remove_src = false;
    let mut operands = Vec::new();
    let mut opts_done = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        if !opts_done && a == "--" {
            opts_done = true;
            i += 1;
            continue;
        }
        if !opts_done && (a == "-n" || a == "--dry-run" || a == "--list-only") {
            dry_run = true;
            i += 1;
            continue;
        }
        if !opts_done && (a == "--delete" || a.starts_with("--delete-")) {
            has_delete = true;
            i += 1;
            continue;
        }
        if !opts_done && a == "--remove-source-files" {
            remove_src = true;
            i += 1;
            continue;
        }
        if !opts_done && matches!(a, "-e" | "--rsh" | "--exclude" | "--include" | "--filter" | "--files-from" | "--exclude-from" | "--include-from" | "--backup-dir" | "--suffix" | "--port" | "--chmod") {
            i += 2;
            continue;
        }
        if !opts_done && a.starts_with('-') {
            if !a.starts_with("--") && a[1..].contains('n') {
                dry_run = true;
            }
            i += 1;
            continue;
        }
        operands.push(a.to_string());
        i += 1;
    }

    if dry_run || operands.len() < 2 {
        return;
    }
    let dst = operands.last().unwrap();
    let srcs = &operands[..operands.len() - 1];
    if !dst.contains(':') {
        out.record_write_target(dst, ctx);
        if has_delete {
            out.record_dir_prefix(dst, ctx);
        }
        for s in srcs {
            if !s.contains(':') && !s.ends_with('/') {
                let b = Path::new(s).file_name().and_then(|x| x.to_str()).unwrap_or("");
                if !b.is_empty() {
                    out.record_write_target(&format!("{}/{b}", dst.trim_end_matches('/')), ctx);
                }
            }
        }
    }
    if remove_src {
        for s in srcs {
            if !s.contains(':') {
                out.record_delete_target(s, ctx);
            }
        }
    }
}

fn inspect_patch(
    args: &[String],
    input_redirects: &[String],
    ctx: &EvalCtx<'_>,
    out: &mut ShellAnalysis,
) {
    let mut dry_run = false;
    let mut base_dir = ".".to_string();
    let mut patch_file: Option<String> = None;
    let mut out_file: Option<String> = None;
    let mut strip_n: usize = 0;
    let mut strip_set = false;
    let mut operands = Vec::new();
    let mut opts_done = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        if !opts_done && a == "--" {
            opts_done = true;
            i += 1;
            continue;
        }
        if !opts_done && matches!(a, "--dry-run" | "-C" | "--check") {
            dry_run = true;
            i += 1;
            continue;
        }
        if !opts_done && matches!(a, "-d" | "--directory") {
            if let Some(d) = args.get(i + 1) {
                base_dir = d.clone();
            }
            i += 2;
            continue;
        }
        if !opts_done && matches!(a, "-i" | "--input") {
            patch_file = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if !opts_done && matches!(a, "-o" | "--output" | "-r" | "--reject-file") {
            out_file = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if !opts_done && a == "-p" {
            if let Some(n) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) {
                strip_n = n;
                strip_set = true;
            }
            i += 2;
            continue;
        }
        if !opts_done {
            if let Some(num_s) = a.strip_prefix("-p").or_else(|| a.strip_prefix("--strip=")) {
                if let Ok(n) = num_s.parse::<usize>() {
                    strip_n = n;
                    strip_set = true;
                    i += 1;
                    continue;
                }
            }
        }
        if !opts_done && a.starts_with('-') {
            i += 1;
            continue;
        }
        operands.push(a.to_string());
        i += 1;
    }

    if dry_run {
        return;
    }
    if let Some(of) = out_file {
        out.record_write_target(&of, ctx);
    }
    if let Some(orig) = operands.first() {
        let joined = if base_dir == "." { orig.clone() } else { format!("{}/{orig}", base_dir.trim_end_matches('/')) };
        out.record_write_target(&joined, ctx);
    }
    if patch_file.is_none() {
        if let Some(p2) = operands.get(1) {
            patch_file = Some(p2.clone());
        } else if let Some(redir) = input_redirects.first() {
            patch_file = Some(redir.clone());
        }
    }
    if operands.is_empty() {
        out.record_dir_prefix(&base_dir, ctx);
    }
    if let Some(pf) = patch_file {
        let resolved = ctx.resolve_fs_path(&pf);
        if let Ok(bytes) = fs::read(&resolved) {
            let capped = &bytes[..bytes.len().min(2 * 1024 * 1024)];
            let text = String::from_utf8_lossy(capped);
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("+++ ").or_else(|| line.strip_prefix("--- ")) {
                    let raw_p = rest.split('\t').next().unwrap_or(rest).split_whitespace().next().unwrap_or("");
                    if raw_p.is_empty() || raw_p == "/dev/null" {
                        continue;
                    }
                    let stripped = if strip_set {
                        let segs: Vec<&str> = raw_p.split('/').collect();
                        if strip_n < segs.len() {
                            segs[strip_n..].join("/")
                        } else {
                            segs.last().copied().unwrap_or(raw_p).to_string()
                        }
                    } else {
                        Path::new(raw_p).file_name().and_then(|s| s.to_str()).unwrap_or(raw_p).to_string()
                    };
                    let joined = if base_dir == "." {
                        stripped
                    } else {
                        format!("{}/{stripped}", base_dir.trim_end_matches('/'))
                    };
                    out.record_write_target(&joined, ctx);
                }
            }
        }
    }
}

fn inspect_chmod(args: &[String], ctx: &EvalCtx<'_>, out: &mut ShellAnalysis) {
    let mut recursive = false;
    let mut positionals = Vec::new();
    let mut opts_done = false;
    for a in args {
        if !opts_done && a == "--" {
            opts_done = true;
            continue;
        }
        if !opts_done && (a == "-R" || a == "--recursive") {
            recursive = true;
            continue;
        }
        if !opts_done && a.starts_with('-') && a.len() > 1 && !is_chmod_mode_token(a) {
            if !a.starts_with("--") && a[1..].contains('R') {
                recursive = true;
            }
            continue;
        }
        positionals.push(a.clone());
    }
    if positionals.len() < 2 {
        return;
    }
    let mode = &positionals[0];
    let targets = &positionals[1..];
    if recursive && mode == "777" && targets.iter().any(|t| t == "/") {
        out.g3_reason = Some(
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] chmod -R 777 / is blocked.".to_string(),
        );
        return;
    }
    if chmod_grants_write(mode) {
        for t in targets {
            out.record_write_target(t, ctx);
        }
    }
}

fn is_chmod_mode_token(s: &str) -> bool {
    s.starts_with("-w") || s.starts_with("+w")
}

fn chmod_grants_write(mode: &str) -> bool {
    if mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        if let Ok(oct) = u32::from_str_radix(mode, 8) {
            return (oct & 0o222) != 0;
        }
    }
    for clause in mode.split(',') {
        for op in ['+', '='] {
            if let Some((_, perms)) = clause.split_once(op) {
                if perms.contains('w') {
                    return true;
                }
            }
        }
    }
    false
}

fn inspect_tar(args: &[String], ctx: &EvalCtx<'_>, out: &mut ShellAnalysis) {
    let mut extract = false;
    let mut list_or_stdout = false;
    let mut create_or_update = false;
    let mut archive_file: Option<String> = None;
    let mut target_dir = ".".to_string();
    let mut positionals = Vec::new();
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        if i == 0 && !a.starts_with('-') {
            // BSD bundled flags e.g. `tar xzf archive.tgz`
            for ch in a.chars() {
                match ch {
                    'x' => extract = true,
                    't' | 'O' => list_or_stdout = true,
                    'c' | 'r' | 'u' => create_or_update = true,
                    'f' => {
                        archive_file = args.get(i + 1).cloned();
                        i += 1;
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        if matches!(a, "-x" | "--extract" | "--get") {
            extract = true;
            i += 1;
            continue;
        }
        if matches!(a, "-t" | "--list" | "-d" | "--diff" | "--compare" | "-O" | "--to-stdout") {
            list_or_stdout = true;
            i += 1;
            continue;
        }
        if matches!(a, "-c" | "--create" | "-r" | "--append" | "-u" | "--update") {
            create_or_update = true;
            i += 1;
            continue;
        }
        if matches!(a, "-f" | "--file") {
            archive_file = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if let Some(f) = a.strip_prefix("--file=") {
            archive_file = Some(f.to_string());
            i += 1;
            continue;
        }
        if matches!(a, "-C" | "--directory") {
            if let Some(d) = args.get(i + 1) {
                target_dir = d.clone();
            }
            i += 2;
            continue;
        }
        if let Some(d) = a.strip_prefix("--directory=") {
            target_dir = d.to_string();
            i += 1;
            continue;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            for (ci, &ch) in chars.iter().enumerate() {
                match ch {
                    'x' => extract = true,
                    't' | 'O' => list_or_stdout = true,
                    'c' | 'r' | 'u' => create_or_update = true,
                    'C' => {
                        if ci + 1 < chars.len() {
                            target_dir = chars[ci + 1..].iter().collect();
                        } else if let Some(d) = args.get(i + 1) {
                            target_dir = d.clone();
                            i += 1;
                        }
                        break;
                    }
                    'f' => {
                        if ci + 1 < chars.len() {
                            archive_file = Some(chars[ci + 1..].iter().collect());
                        } else {
                            archive_file = args.get(i + 1).cloned();
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        positionals.push(a.to_string());
        i += 1;
    }

    if list_or_stdout {
        return;
    }
    if create_or_update {
        if let Some(af) = archive_file {
            out.record_write_target(&af, ctx);
        }
        return;
    }
    if extract {
        out.record_dir_prefix(&target_dir, ctx);
        let af = archive_file.or_else(|| positionals.first().cloned());
        if let Some(af_path) = af {
            let resolved = ctx.resolve_fs_path(&af_path);
            if let Ok(bytes) = fs::read(&resolved) {
                inspect_tar_bytes(&bytes, &target_dir, ctx, out);
            }
        }
    }
}

fn has_zip_slip_traversal(member_name: &str) -> bool {
    let fwd = member_name.replace('\\', "/");
    if fwd.starts_with('/') {
        return true;
    }
    for comp in Path::new(&fwd).components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return true;
        }
    }
    false
}

fn inspect_tar_bytes(bytes: &[u8], target_dir: &str, ctx: &EvalCtx<'_>, out: &mut ShellAnalysis) {
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut next_long_name: Option<String> = None;

    while offset + 512 <= bytes.len() && count < 4096 {
        let hdr = &bytes[offset..offset + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let raw_name = parse_nul_str(&hdr[0..100]);
        let prefix = if &hdr[257..262] == b"ustar" {
            parse_nul_str(&hdr[345..500])
        } else {
            String::new()
        };
        let typeflag = hdr[156];
        let linkname = parse_nul_str(&hdr[157..257]);
        let size = parse_tar_octal(&hdr[124..136]);
        offset += 512;

        let data_end = offset.saturating_add(size);
        let padded_end = (data_end + 511) & !511;

        if typeflag == b'L' && data_end <= bytes.len() {
            next_long_name = Some(parse_nul_str(&bytes[offset..data_end]));
            offset = padded_end;
            continue;
        }

        let name = next_long_name.take().unwrap_or_else(|| {
            if prefix.is_empty() {
                raw_name
            } else {
                format!("{prefix}/{raw_name}")
            }
        });
        count += 1;

        if !name.is_empty() {
            if has_zip_slip_traversal(&name) {
                out.g3_reason = Some(format!(
                    "[G3:ARCHIVE_TRAVERSAL_BLOCKED] Archive member {name:?} escapes target directory."
                ));
                return;
            }
            if matches!(typeflag, b'1' | b'2') && !linkname.is_empty() {
                if linkname.starts_with('/') || link_escapes_archive_root(&name, &linkname) {
                    out.g3_reason = Some(format!(
                        "[G3:ARCHIVE_TRAVERSAL_BLOCKED] Archive link {name:?} -> {linkname:?} escapes target directory."
                    ));
                    return;
                }
            }
            let joined = if target_dir == "." {
                name
            } else {
                format!("{}/{name}", target_dir.trim_end_matches('/'))
            };
            out.record_write_target(&joined, ctx);
        }

        if padded_end <= offset || padded_end > bytes.len() {
            break;
        }
        offset = padded_end;
    }
}

fn link_escapes_archive_root(member: &str, linkname: &str) -> bool {
    let member_fwd = member.replace('\\', "/");
    let link_fwd = linkname.replace('\\', "/");
    let mut stack: Vec<&str> = member_fwd
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if !stack.is_empty() {
        stack.pop();
    }
    for seg in link_fwd.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return true;
            }
        } else {
            stack.push(seg);
        }
    }
    false
}

fn parse_nul_str(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).to_string()
}

fn parse_tar_octal(slice: &[u8]) -> usize {
    if !slice.is_empty() && (slice[0] & 0x80) != 0 {
        let mut acc = 0usize;
        for &b in &slice[slice.len().saturating_sub(8)..] {
            acc = (acc << 8) | (b as usize);
        }
        return acc;
    }
    let s = parse_nul_str(slice);
    let trimmed = s.trim_matches(|c: char| c == ' ' || c == '\0');
    usize::from_str_radix(trimmed, 8).unwrap_or(0)
}

fn inspect_unzip(args: &[String], ctx: &EvalCtx<'_>, out: &mut ShellAnalysis) {
    let mut readonly = false;
    let mut target_dir = ".".to_string();
    let mut archive: Option<String> = None;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-l" | "-t" | "-v" | "-p" | "-c" | "-Z") {
            readonly = true;
            i += 1;
            continue;
        }
        if a == "-d" {
            if let Some(d) = args.get(i + 1) {
                target_dir = d.clone();
            }
            i += 2;
            continue;
        }
        if a == "-P" {
            i += 2;
            continue;
        }
        if a == "-x" {
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            if a[1..].chars().any(|c| matches!(c, 'l' | 't' | 'p' | 'c' | 'Z')) {
                readonly = true;
            }
            i += 1;
            continue;
        }
        if archive.is_none() {
            archive = Some(a.to_string());
        }
        i += 1;
    }

    if readonly {
        return;
    }
    out.record_dir_prefix(&target_dir, ctx);
    let Some(arch) = archive else {
        return;
    };
    let mut resolved = ctx.resolve_fs_path(&arch);
    if !resolved.is_file() {
        let with_ext = PathBuf::from(format!("{}.zip", resolved.display()));
        if with_ext.is_file() {
            resolved = with_ext;
        }
    }
    if let Ok(bytes) = fs::read(&resolved) {
        inspect_zip_bytes(&bytes, &target_dir, ctx, out);
    }
}

fn inspect_zip_bytes(bytes: &[u8], target_dir: &str, ctx: &EvalCtx<'_>, out: &mut ShellAnalysis) {
    let mut members: Vec<String> = Vec::new();

    // 1. Scan End of Central Directory (`PK\x05\x06`) from the end (up to 66 KiB).
    let min_eocd = bytes.len().saturating_sub(65_558);
    let mut cd_parsed = false;
    if bytes.len() >= 22 {
        let mut pos = bytes.len() - 22;
        loop {
            if &bytes[pos..pos + 4] == b"PK\x05\x06" {
                let cd_size = u32::from_le_bytes([bytes[pos + 12], bytes[pos + 13], bytes[pos + 14], bytes[pos + 15]]) as usize;
                let cd_off = u32::from_le_bytes([bytes[pos + 16], bytes[pos + 17], bytes[pos + 18], bytes[pos + 19]]) as usize;
                if cd_off.saturating_add(cd_size) <= bytes.len() {
                    let mut p = cd_off;
                    let end = cd_off + cd_size;
                    while p + 46 <= end && members.len() < 4096 {
                        if &bytes[p..p + 4] != b"PK\x01\x02" {
                            break;
                        }
                        let fn_len = u16::from_le_bytes([bytes[p + 28], bytes[p + 29]]) as usize;
                        let ex_len = u16::from_le_bytes([bytes[p + 30], bytes[p + 31]]) as usize;
                        let cm_len = u16::from_le_bytes([bytes[p + 32], bytes[p + 33]]) as usize;
                        if p + 46 + fn_len > end {
                            break;
                        }
                        members.push(String::from_utf8_lossy(&bytes[p + 46..p + 46 + fn_len]).to_string());
                        p += 46 + fn_len + ex_len + cm_len;
                    }
                    cd_parsed = true;
                }
                break;
            }
            if pos <= min_eocd {
                break;
            }
            pos -= 1;
        }
    }

    // 2. Fallback scan of Local File Headers (`PK\x03\x04`).
    if !cd_parsed {
        let mut p = 0usize;
        while p + 30 <= bytes.len() && members.len() < 4096 {
            if &bytes[p..p + 4] != b"PK\x03\x04" {
                break;
            }
            let comp_sz = u32::from_le_bytes([bytes[p + 18], bytes[p + 19], bytes[p + 20], bytes[p + 21]]) as usize;
            let fn_len = u16::from_le_bytes([bytes[p + 26], bytes[p + 27]]) as usize;
            let ex_len = u16::from_le_bytes([bytes[p + 28], bytes[p + 29]]) as usize;
            if p + 30 + fn_len > bytes.len() {
                break;
            }
            members.push(String::from_utf8_lossy(&bytes[p + 30..p + 30 + fn_len]).to_string());
            p = p.saturating_add(30 + fn_len + ex_len + comp_sz);
        }
    }

    for name in members {
        if has_zip_slip_traversal(&name) {
            out.g3_reason = Some(format!(
                "[G3:ARCHIVE_TRAVERSAL_BLOCKED] Zip archive member {name:?} escapes target directory."
            ));
            return;
        }
        let joined = if target_dir == "." {
            name
        } else {
            format!("{}/{name}", target_dir.trim_end_matches('/'))
        };
        out.record_write_target(&joined, ctx);
    }
}
