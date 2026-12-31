//! Lossless gap-marked skeletonizer (`[...elided L{start}-L{end} ({count} lines) | ref: {id}...]`)
//! with pinned error/stacktrace spans and 4 unconditional passthrough lock predicates.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

pub const DEFAULT_THRESHOLD_BYTES: usize = 4096;
pub const DEFAULT_THRESHOLD_LINES: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassthroughReason {
    EnvPassthrough,
    InteractiveTty,
    MachineOutputFlag,
    BinaryNul,
    BelowThreshold,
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
            "--json" | "--porcelain" | "-z" | "--null" | "--format=json" | "--quiet" | "-q"
        ) || s.starts_with("--format=json")
            || s.starts_with("--porcelain=")
        {
            return true;
        }
        if s == "--format" {
            if let Some(next) = args.get(idx + 1) {
                if next.eq_ignore_ascii_case("json") {
                    return true;
                }
            }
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
}

impl Default for SkeletonConfig {
    fn default() -> Self {
        Self {
            threshold_bytes: DEFAULT_THRESHOLD_BYTES,
            threshold_lines: DEFAULT_THRESHOLD_LINES,
            head_lines: 2,
            tail_lines: 5,
            max_pinned_diagnostics: 20,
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

/// Skeletonizes large tool output while preserving pinned error/stacktrace spans and framing
/// every omitted span with `[...elided L{start}-L{end} ({count} lines) | ref: {id}...]`.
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

    if total_bytes < cfg.threshold_bytes && total_lines < cfg.threshold_lines {
        return SkeletonResult {
            folded: false,
            passthrough_reason: Some(PassthroughReason::BelowThreshold),
            raw_bytes: total_bytes,
            raw_lines: total_lines,
            rendered: text.into_owned(),
            elided_gaps: Vec::new(),
        };
    }

    let mut keep = vec![false; total_lines];
    for idx in 0..cfg.head_lines.min(total_lines) {
        keep[idx] = true;
    }
    let tail_start = total_lines.saturating_sub(cfg.tail_lines);
    for flag in &mut keep[tail_start..total_lines] {
        *flag = true;
    }

    let rx = diag_regex();
    let mut pinned = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        if pinned >= cfg.max_pinned_diagnostics {
            break;
        }
        if rx.is_match(line) {
            keep[idx] = true;
            // Keep immediate stack-frame continuation line when present.
            if idx + 1 < total_lines && lines[idx + 1].starts_with("  ") {
                keep[idx + 1] = true;
            }
            pinned += 1;
        }
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut gaps: Vec<ElidedGap> = Vec::new();
    let mut i = 0usize;
    while i < total_lines {
        if keep[i] {
            out_lines.push(format!("L{}: {}", i + 1, lines[i]));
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

    SkeletonResult {
        folded: true,
        passthrough_reason: None,
        raw_bytes: total_bytes,
        raw_lines: total_lines,
        rendered: out_lines.join("\n"),
        elided_gaps: gaps,
    }
}

fn count_lines_bytes(raw: &[u8]) -> usize {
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

        // 3. Machine output flags (--json / --porcelain)
        let args_json = vec!["git".to_string(), "status".to_string(), "--porcelain".to_string()];
        let r_json = check_passthrough_locks(&PassthroughContext {
            args: &args_json,
            stdout_isatty: false,
            vesper_passthrough_env: false,
            raw_output: big.as_bytes(),
        });
        assert_eq!(r_json, Some(PassthroughReason::MachineOutputFlag));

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
    fn skeletonizer_preserves_pinned_errors_and_emits_canonical_elided_markers() {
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
}
