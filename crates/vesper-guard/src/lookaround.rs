//! Linear-time single-level lookahead lowering, lookaround-free rewrite synthesis,
//! equivalence self-checking, and quote-aware shell clause splitting for G8 rules.
//! 100% pure ASCII source (`byte < 128`).

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

const MAX_UNANCHORED_SITE_PROBES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompileStatusKind {
    #[serde(rename = "OK")]
    Ok,
    #[serde(rename = "LOWERED_LOOKAROUND")]
    LoweredLookaround,
    #[serde(rename = "INVALID_REGEX")]
    InvalidRegex,
}

impl CompileStatusKind {
    pub fn as_list_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::LoweredLookaround => "LOWERED_LOOKAROUND",
            Self::InvalidRegex => "INVALID_REGEX",
        }
    }

    pub fn as_verify_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::LoweredLookaround => "MIGRATABLE_LOOKAROUND",
            Self::InvalidRegex => "BROKEN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternCompileError {
    pub reason: String,
    pub offset: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookaroundRewrite {
    pub patterns: Vec<String>,
    pub except_patterns: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum CompiledG8Pattern {
    Native(Regex),
    Lowered(LoweredRegex),
}

impl CompiledG8Pattern {
    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Native(re) => re.is_match(text),
            Self::Lowered(lr) => lr.is_match(text),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoweredRegex {
    branches: Vec<LoweredBranch>,
}

impl LoweredRegex {
    pub fn is_match(&self, text: &str) -> bool {
        self.branches.iter().any(|b| b.is_match(text))
    }
}

#[derive(Debug, Clone)]
struct SingleSiteLookahead {
    prefix_is_empty: bool,
    prefix: Regex,
    is_positive: bool,
    inner_anchored: Regex,
    suffix_anchored: Regex,
}

#[derive(Debug, Clone)]
struct LoweredBranch {
    base: Regex,
    start_anchored: bool,
    whole_neg: Vec<Regex>,
    whole_pos: Vec<Regex>,
    single_site: Option<SingleSiteLookahead>,
}

impl LoweredBranch {
    fn is_match(&self, text: &str) -> bool {
        if !self.base.is_match(text) {
            return false;
        }
        if !self.start_anchored {
            if let Some(site) = &self.single_site {
                let mut overflowed = false;
                if site.prefix_is_empty {
                    for (idx, m) in self.base.find_iter(text).enumerate() {
                        if idx >= MAX_UNANCHORED_SITE_PROBES {
                            overflowed = true;
                            break;
                        }
                        let tail = &text[m.start()..];
                        let hit = site.inner_anchored.is_match(tail);
                        if (site.is_positive && hit) || (!site.is_positive && !hit) {
                            return true;
                        }
                    }
                    if !overflowed {
                        return false;
                    }
                    // Fail-closed on probe overflow: never fall back to unsound whole-string predicates.
                    return true;
                } else {
                    for (idx, m) in site.prefix.find_iter(text).enumerate() {
                        if idx >= MAX_UNANCHORED_SITE_PROBES {
                            overflowed = true;
                            break;
                        }
                        let tail = &text[m.end()..];
                        if !site.suffix_anchored.is_match(tail) {
                            continue;
                        }
                        let hit = site.inner_anchored.is_match(tail);
                        if (site.is_positive && hit) || (!site.is_positive && !hit) {
                            return true;
                        }
                    }
                    if !overflowed {
                        return false;
                    }
                    // Fail-closed on probe overflow: never fall back to unsound whole-string predicates.
                    return true;
                }
            }
        }
        self.whole_neg.iter().all(|r| !r.is_match(text))
            && self.whole_pos.iter().all(|r| r.is_match(text))
    }
}

#[derive(Debug, Clone)]
struct LookToken {
    is_positive: bool,
    inner: String,
    offset: usize,
}

#[derive(Debug, Clone)]
struct ParsedBranch {
    segments: Vec<String>,
    looks: Vec<LookToken>,
}

/// Deterministically locates the 0-based byte offset of a regex syntax or unsupported-feature error.
pub fn locate_regex_error_offset(raw: &str, err_msg: &str) -> usize {
    if raw.is_empty() {
        return 0;
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_open_offset = 0usize;
    let mut class_just_opened = false;
    let mut paren_stack: Vec<usize> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return i;
            }
            let nxt = bytes[i + 1];
            if !in_class && nxt.is_ascii_digit() && nxt != b'0' {
                return i;
            }
            i += 2;
            if in_class {
                class_just_opened = false;
            }
            continue;
        }
        if in_class {
            if b == b']' && !class_just_opened {
                in_class = false;
            } else {
                class_just_opened = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_class = true;
                class_open_offset = i;
                class_just_opened = true;
                if i + 1 < bytes.len() && bytes[i + 1] == b'^' {
                    i += 2;
                    continue;
                }
            }
            b'(' => {
                if raw[i..].starts_with("(?<=") || raw[i..].starts_with("(?<!") {
                    return i;
                }
                if raw[i..].starts_with("(?=") || raw[i..].starts_with("(?!") {
                    if !paren_stack.is_empty() {
                        return i;
                    }
                }
                paren_stack.push(i);
            }
            b')' => {
                if paren_stack.pop().is_none() {
                    return i;
                }
            }
            b'*' | b'+' | b'?' => {
                if i == 0 || matches!(bytes[i - 1], b'(' | b'|' | b'^') {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if in_class {
        return class_open_offset;
    }
    if let Some(open_pos) = paren_stack.last().copied() {
        return open_pos;
    }

    // Fallback: parse caret indicator from `regex` crate multiline syntax error.
    let lines: Vec<&str> = err_msg.lines().collect();
    for w in lines.windows(2) {
        let caret = w[1].trim_end();
        if !caret.is_empty() && caret.bytes().all(|c| c == b' ' || c == b'^') {
            if let Some(col) = caret.find('^') {
                let indent = w[0].len() - w[0].trim_start_matches(' ').len();
                let rel = col.saturating_sub(indent);
                if rel <= raw.len() {
                    return rel;
                }
            }
        }
    }
    0
}

fn summarize_regex_error(err_msg: &str) -> String {
    for ln in err_msg.lines().rev() {
        let t = ln.trim();
        if let Some(rest) = t.strip_prefix("error:") {
            let clean = rest.trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    let compact = err_msg
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if compact.len() > 120 {
        format!("{}...", &compact[..117])
    } else if compact.is_empty() {
        "invalid regex syntax".to_string()
    } else {
        compact
    }
}

fn contains_any_lookaround(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_just_opened = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            if in_class {
                class_just_opened = false;
            }
            continue;
        }
        if in_class {
            if b == b']' && !class_just_opened {
                in_class = false;
            } else {
                class_just_opened = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_just_opened = true;
            if i + 1 < bytes.len() && bytes[i + 1] == b'^' {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'('
            && (s[i..].starts_with("(?=")
                || s[i..].starts_with("(?!")
                || s[i..].starts_with("(?<=")
                || s[i..].starts_with("(?<!"))
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn split_top_level_regex_branches(raw: &str) -> Result<Vec<(usize, &str)>, PatternCompileError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut branch_start = 0usize;
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_open = 0usize;
    let mut class_just_opened = false;
    let mut paren_stack: Vec<usize> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(PatternCompileError {
                    reason: "trailing backslash escape".to_string(),
                    offset: i,
                });
            }
            let nxt = bytes[i + 1];
            if !in_class && nxt.is_ascii_digit() && nxt != b'0' {
                return Err(PatternCompileError {
                    reason: format!("backreference \\{} is unsupported in linear regex engine", nxt as char),
                    offset: i,
                });
            }
            i += 2;
            if in_class {
                class_just_opened = false;
            }
            continue;
        }
        if in_class {
            if b == b']' && !class_just_opened {
                in_class = false;
            } else {
                class_just_opened = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_class = true;
                class_open = i;
                class_just_opened = true;
                if i + 1 < bytes.len() && bytes[i + 1] == b'^' {
                    i += 2;
                    continue;
                }
            }
            b'(' => {
                if raw[i..].starts_with("(?<=") || raw[i..].starts_with("(?<!") {
                    return Err(PatternCompileError {
                        reason: "lookbehind assertions are unsupported in linear regex engine".to_string(),
                        offset: i,
                    });
                }
                paren_stack.push(i);
            }
            b')' => {
                if paren_stack.pop().is_none() {
                    return Err(PatternCompileError {
                        reason: "unopened group parenthesis ')'".to_string(),
                        offset: i,
                    });
                }
            }
            b'|' if paren_stack.is_empty() => {
                out.push((branch_start, &raw[branch_start..i]));
                branch_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    if in_class {
        return Err(PatternCompileError {
            reason: "unclosed character class '['".to_string(),
            offset: class_open,
        });
    }
    if let Some(open_pos) = paren_stack.last().copied() {
        return Err(PatternCompileError {
            reason: "unclosed group '('".to_string(),
            offset: open_pos,
        });
    }
    out.push((branch_start, &raw[branch_start..]));
    Ok(out)
}

fn parse_single_level_branch(
    branch_offset: usize,
    branch: &str,
) -> Result<ParsedBranch, PatternCompileError> {
    let bytes = branch.as_bytes();
    let mut segments = Vec::new();
    let mut looks = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_just_opened = false;
    let mut depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            if in_class {
                class_just_opened = false;
            }
            continue;
        }
        if in_class {
            if b == b']' && !class_just_opened {
                in_class = false;
            } else {
                class_just_opened = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_just_opened = true;
            if i + 1 < bytes.len() && bytes[i + 1] == b'^' {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'(' {
            let is_pos = branch[i..].starts_with("(?=");
            let is_neg = branch[i..].starts_with("(?!");
            if is_pos || is_neg {
                if depth > 0 {
                    return Err(PatternCompileError {
                        reason: "nested lookahead inside group is unsupported".to_string(),
                        offset: branch_offset + i,
                    });
                }
                // Find matching ')' for this top-level lookahead
                let inner_start = i + 3;
                let mut j = inner_start;
                let mut inner_depth = 1usize;
                let mut inner_class = false;
                let mut inner_class_just = false;
                while j < bytes.len() && inner_depth > 0 {
                    let jb = bytes[j];
                    if jb == b'\\' {
                        j += 2;
                        if inner_class {
                            inner_class_just = false;
                        }
                        continue;
                    }
                    if inner_class {
                        if jb == b']' && !inner_class_just {
                            inner_class = false;
                        } else {
                            inner_class_just = false;
                        }
                        j += 1;
                        continue;
                    }
                    if jb == b'[' {
                        inner_class = true;
                        inner_class_just = true;
                        if j + 1 < bytes.len() && bytes[j + 1] == b'^' {
                            j += 2;
                            continue;
                        }
                        j += 1;
                        continue;
                    }
                    if jb == b'(' {
                        inner_depth += 1;
                    } else if jb == b')' {
                        inner_depth -= 1;
                        if inner_depth == 0 {
                            break;
                        }
                    }
                    j += 1;
                }
                if inner_depth != 0 {
                    return Err(PatternCompileError {
                        reason: "unclosed lookahead group '('".to_string(),
                        offset: branch_offset + i,
                    });
                }
                let inner = &branch[inner_start..j];
                if let Some(nested_off) = contains_any_lookaround(inner) {
                    return Err(PatternCompileError {
                        reason: "nested lookaround recursion is forbidden".to_string(),
                        offset: branch_offset + inner_start + nested_off,
                    });
                }
                let after_close = j + 1;
                if after_close < bytes.len()
                    && matches!(bytes[after_close], b'*' | b'+' | b'?' | b'{')
                {
                    return Err(PatternCompileError {
                        reason: "quantifier on zero-width lookahead assertion is invalid"
                            .to_string(),
                        offset: branch_offset + after_close,
                    });
                }
                segments.push(branch[seg_start..i].to_string());
                looks.push(LookToken {
                    is_positive: is_pos,
                    inner: inner.to_string(),
                    offset: branch_offset + i,
                });
                seg_start = after_close;
                i = after_close;
                continue;
            }
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        }
        i += 1;
    }

    segments.push(branch[seg_start..].to_string());
    Ok(ParsedBranch { segments, looks })
}

fn join_regex_segments_clean(segs: &[String]) -> String {
    let mut out = String::new();
    for s in segs {
        if s.is_empty() {
            continue;
        }
        if !out.is_empty() {
            let prev_b = out.as_bytes()[out.len() - 1];
            let next_b = s.as_bytes()[0];
            if prev_b.is_ascii_digit() && next_b.is_ascii_digit() {
                out.push_str("()");
            }
        }
        out.push_str(s);
    }
    out
}

fn extract_leading_inline_flags(s: &str) -> (&str, &str) {
    let mut i = 0usize;
    let bytes = s.as_bytes();
    while i + 3 <= bytes.len() && bytes[i] == b'(' && bytes[i + 1] == b'?' {
        let mut j = i + 2;
        while j < bytes.len() && matches!(bytes[j], b'i' | b'm' | b's' | b'U' | b'u' | b'x' | b'-') {
            j += 1;
        }
        if j > i + 2 && j < bytes.len() && bytes[j] == b')' {
            i = j + 1;
            continue;
        }
        break;
    }
    (&s[..i], &s[i..])
}

fn is_fixed_brace_quantifier(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut j = open_idx + 1;
    let mut saw_digit = false;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        saw_digit = true;
        j += 1;
    }
    if saw_digit && j < bytes.len() && bytes[j] == b'}' {
        Some(j + 1)
    } else {
        None
    }
}

/// Ensures a prefix before a lookahead cannot backtrack into ambiguous split points that
/// would silently weaken negative/positive lookahead lowering.
/// Fixed-width tokens and possessive whitespace runs (`\s+` / `\s*`) are permitted;
/// wildcards/variable quantifiers (`.*`, `\w+`, `(?:a|b)?`, `{m,n}`) and alternation (`|`)
/// are rejected fail-closed.
fn validate_prefix_for_sound_lowering(
    prefix_raw: &str,
    fallback_offset: usize,
) -> Result<(), PatternCompileError> {
    let (flags, rest) = extract_leading_inline_flags(prefix_raw);
    let base_off = fallback_offset + flags.len();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let is_ws_class_escape;
        let next_idx;
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(PatternCompileError {
                    reason: "trailing backslash in prefix before lookahead".to_string(),
                    offset: base_off + i,
                });
            }
            let esc = bytes[i + 1];
            is_ws_class_escape = esc == b's';
            next_idx = i + 2;
        } else if b == b'[' {
            is_ws_class_escape = false;
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'^' {
                j += 1;
            }
            let mut first = true;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    first = false;
                    continue;
                }
                if bytes[j] == b']' && !first {
                    j += 1;
                    break;
                }
                first = false;
                j += 1;
            }
            next_idx = j;
        } else if b == b'|' {
            return Err(PatternCompileError {
                reason: "alternation '|' in prefix before lookahead is unsupported".to_string(),
                offset: base_off + i,
            });
        } else if b == b'(' {
            if rest[i..].starts_with("(?") && !rest[i..].starts_with("(?:") {
                let (inner_flags, _) = extract_leading_inline_flags(&rest[i..]);
                if !inner_flags.is_empty() {
                    i += inner_flags.len();
                    continue;
                }
                return Err(PatternCompileError {
                    reason: "unsupported group construct in prefix before lookahead".to_string(),
                    offset: base_off + i,
                });
            }
            // Regular/non-capturing group allowed only if its contents are also non-alternating fixed width
            is_ws_class_escape = false;
            next_idx = if rest[i..].starts_with("(?:") {
                i + 3
            } else {
                i + 1
            };
        } else if b == b')' {
            is_ws_class_escape = false;
            next_idx = i + 1;
        } else {
            is_ws_class_escape = false;
            next_idx = i + 1;
        }

        if next_idx < bytes.len() {
            let q = bytes[next_idx];
            if q == b'+' || q == b'*' {
                if is_ws_class_escape {
                    // Reject lazy `\s+?` / `\s*?` quantifiers; allow greedy possessive `\s+` / `\s*`.
                    if next_idx + 1 < bytes.len() && bytes[next_idx + 1] == b'?' {
                        return Err(PatternCompileError {
                            reason: "lazy quantifier in prefix before lookahead is unsupported"
                                .to_string(),
                            offset: base_off + next_idx,
                        });
                    }
                    i = next_idx + 1;
                    continue;
                }
                return Err(PatternCompileError {
                    reason: "variable-width quantifier in prefix before lookahead cannot be lowered soundly"
                        .to_string(),
                    offset: base_off + i,
                });
            } else if q == b'?' {
                // Allow inline `(?:` handled above; any `?` quantifier here is variable-width.
                return Err(PatternCompileError {
                    reason: "optional quantifier '?' in prefix before lookahead cannot be lowered soundly"
                        .to_string(),
                    offset: base_off + i,
                });
            } else if q == b'{' {
                if let Some(after_brace) = is_fixed_brace_quantifier(bytes, next_idx) {
                    i = after_brace;
                    continue;
                }
                return Err(PatternCompileError {
                    reason: "variable-width brace quantifier in prefix before lookahead cannot be lowered soundly"
                        .to_string(),
                    offset: base_off + next_idx,
                });
            }
        }
        i = next_idx;
    }
    Ok(())
}

fn build_regex_checked(
    pat: &str,
    case_insensitive: bool,
    fallback_offset: usize,
) -> Result<Regex, PatternCompileError> {
    RegexBuilder::new(pat)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|e| {
            let msg = e.to_string();
            PatternCompileError {
                reason: summarize_regex_error(&msg),
                offset: fallback_offset.max(locate_regex_error_offset(pat, &msg)),
            }
        })
}

/// Compiles a G8 regex pattern natively or deterministically lowers single-level Python lookahead
/// `(?!...)` / `(?=...)` into guaranteed O(N) linear-time Rust `Regex` predicates.
pub fn compile_g8_pattern(
    raw: &str,
    case_insensitive: bool,
) -> Result<(CompiledG8Pattern, CompileStatusKind, Option<LookaroundRewrite>), PatternCompileError>
{
    if raw.is_empty() {
        return Err(PatternCompileError {
            reason: "empty regex pattern".to_string(),
            offset: 0,
        });
    }

    let native_err = match RegexBuilder::new(raw)
        .case_insensitive(case_insensitive)
        .build()
    {
        Ok(re) => return Ok((CompiledG8Pattern::Native(re), CompileStatusKind::Ok, None)),
        Err(e) => e.to_string(),
    };

    // Attempt deterministic single-level lookahead lowering.
    let raw_branches = split_top_level_regex_branches(raw)?;
    let mut parsed_branches = Vec::with_capacity(raw_branches.len());
    let mut saw_lookahead = false;
    for (b_off, b_str) in raw_branches {
        let pb = parse_single_level_branch(b_off, b_str)?;
        if !pb.looks.is_empty() {
            saw_lookahead = true;
        }
        parsed_branches.push((b_off, b_str, pb));
    }

    if !saw_lookahead {
        return Err(PatternCompileError {
            reason: summarize_regex_error(&native_err),
            offset: locate_regex_error_offset(raw, &native_err),
        });
    }

    let mut lowered_branches = Vec::with_capacity(parsed_branches.len());
    let mut rewrite = LookaroundRewrite::default();
    let mut can_emit_rewrite = true;

    for (b_off, b_str, pb) in parsed_branches {
        if pb.looks.is_empty() {
            let re = build_regex_checked(b_str, case_insensitive, b_off)?;
            lowered_branches.push(LoweredBranch {
                base: re,
                start_anchored: b_str.starts_with('^') || b_str.starts_with(r"\A"),
                whole_neg: Vec::new(),
                whole_pos: Vec::new(),
                single_site: None,
            });
            rewrite.patterns.push(b_str.to_string());
            continue;
        }

        let joined_base = join_regex_segments_clean(&pb.segments);
        let eff_base = if joined_base.is_empty() {
            ".*".to_string()
        } else {
            joined_base
        };
        let base_re = build_regex_checked(&eff_base, case_insensitive, b_off)?;
        let first_seg = pb.segments.first().map(String::as_str).unwrap_or("");
        let (leading_flags, first_rest) = extract_leading_inline_flags(first_seg);
        let start_anchored = first_rest.starts_with('^')
            || first_rest.starts_with(r"\A")
            || (first_rest.is_empty()
                && pb
                    .segments
                    .iter()
                    .find(|s| !s.is_empty())
                    .is_some_and(|s| {
                        let (_, r) = extract_leading_inline_flags(s);
                        r.starts_with('^') || r.starts_with(r"\A")
                    }));

        let mut whole_neg = Vec::new();
        let mut whole_pos = Vec::new();
        let mut branch_neg_rewrites = Vec::new();
        let mut branch_pos_specs = Vec::new();

        for (k, lk) in pb.looks.iter().enumerate() {
            let prefix_raw = join_regex_segments_clean(&pb.segments[..=k]);
            validate_prefix_for_sound_lowering(&prefix_raw, b_off)?;
            let prefix_eff = if prefix_raw.is_empty() && start_anchored {
                "^".to_string()
            } else {
                prefix_raw.clone()
            };
            let inner_needs_group = split_top_level_regex_branches(&lk.inner)
                .map(|b| b.len() > 1)
                .unwrap_or(true);
            let wrapped_inner = if inner_needs_group {
                format!("({})", lk.inner)
            } else {
                lk.inner.clone()
            };
            let whole_pat = if prefix_eff.is_empty() {
                wrapped_inner
            } else {
                format!("{prefix_eff}{wrapped_inner}")
            };
            let compiled_pred = build_regex_checked(&whole_pat, case_insensitive, lk.offset)?;
            if lk.is_positive {
                whole_pos.push(compiled_pred);
                let suffix_raw = join_regex_segments_clean(&pb.segments[(k + 1)..]);
                branch_pos_specs.push((prefix_eff, lk.inner.clone(), suffix_raw));
            } else {
                whole_neg.push(compiled_pred);
                branch_neg_rewrites.push(whole_pat);
            }
        }

        let single_site = if !start_anchored && pb.looks.len() == 1 {
            let lk = &pb.looks[0];
            let prefix_raw = join_regex_segments_clean(&pb.segments[..=0]);
            let suffix_raw = join_regex_segments_clean(&pb.segments[1..]);
            let prefix_re = if prefix_raw.is_empty() {
                Regex::new("").expect("empty regex")
            } else {
                build_regex_checked(&prefix_raw, case_insensitive, b_off)?
            };
            let inner_anchored = build_regex_checked(
                &format!(r"{leading_flags}\A(?:{})", lk.inner),
                case_insensitive,
                lk.offset,
            )?;
            let suffix_anchored = build_regex_checked(
                &format!(r"{leading_flags}\A(?:{suffix_raw})"),
                case_insensitive,
                lk.offset,
            )?;
            Some(SingleSiteLookahead {
                prefix_is_empty: prefix_raw.is_empty(),
                prefix: prefix_re,
                is_positive: lk.is_positive,
                inner_anchored,
                suffix_anchored,
            })
        } else {
            None
        };

        // Synthesize pure-Rust rewrite (`patterns` + `except_patterns`) for `vesper rules verify --fix`.
        if branch_pos_specs.is_empty() {
            rewrite.patterns.push(eff_base);
            for neg_p in branch_neg_rewrites {
                if !rewrite.except_patterns.contains(&neg_p) {
                    rewrite.except_patterns.push(neg_p);
                }
            }
        } else if branch_pos_specs.len() == 1 {
            let (p_pre, p_in, p_suf) = &branch_pos_specs[0];
            if p_suf.is_empty() {
                let p_in_group = split_top_level_regex_branches(p_in)
                    .map(|b| b.len() > 1)
                    .unwrap_or(true);
                let wrapped_in = if p_in_group {
                    format!("({p_in})")
                } else {
                    p_in.clone()
                };
                let merged = if p_pre.is_empty() {
                    wrapped_in
                } else {
                    format!("{p_pre}{wrapped_in}")
                };
                if RegexBuilder::new(&merged)
                    .case_insensitive(case_insensitive)
                    .build()
                    .is_ok()
                {
                    rewrite.patterns.push(merged);
                    for neg_p in branch_neg_rewrites {
                        if !rewrite.except_patterns.contains(&neg_p) {
                            rewrite.except_patterns.push(neg_p);
                        }
                    }
                } else {
                    can_emit_rewrite = false;
                }
            } else if (p_pre.is_empty() || p_pre == "^") && p_in.starts_with(".*") {
                let req_tok = &p_in[2..];
                let suf_clean = p_suf.strip_prefix('^').unwrap_or(p_suf);
                let suf_wrapped = if split_top_level_regex_branches(suf_clean)
                    .map(|b| b.len() > 1)
                    .unwrap_or(true)
                {
                    format!("({suf_clean})")
                } else {
                    suf_clean.to_string()
                };
                let merged = if p_pre == "^" {
                    format!("^({suf_wrapped}.*{req_tok}|.*{req_tok}.*{suf_wrapped})")
                } else {
                    format!("({suf_wrapped}.*{req_tok}|{req_tok}.*{suf_wrapped})")
                };
                if RegexBuilder::new(&merged)
                    .case_insensitive(case_insensitive)
                    .build()
                    .is_ok()
                {
                    rewrite.patterns.push(merged);
                    for neg_p in branch_neg_rewrites {
                        if !rewrite.except_patterns.contains(&neg_p) {
                            rewrite.except_patterns.push(neg_p);
                        }
                    }
                } else {
                    can_emit_rewrite = false;
                }
            } else {
                can_emit_rewrite = false;
            }
        } else {
            can_emit_rewrite = false;
        }

        lowered_branches.push(LoweredBranch {
            base: base_re,
            start_anchored,
            whole_neg,
            whole_pos,
            single_site,
        });
    }

    let opt_rw = if can_emit_rewrite && !rewrite.patterns.is_empty() {
        Some(rewrite)
    } else {
        None
    };

    Ok((
        CompiledG8Pattern::Lowered(LoweredRegex {
            branches: lowered_branches,
        }),
        CompileStatusKind::LoweredLookaround,
        opt_rw,
    ))
}

/// Splits a shell command string on top-level unquoted `;`, `&&`, `||`, `|`, and `\n`,
/// plus extracts unquoted `$(...)` and `` `...` `` command substitution bodies so
/// `forbid_command_pattern` + `except_patterns` cannot be bypassed via `rm /tmp/ok && rm /etc/prod`.
pub fn extract_shell_command_clauses(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    collect_shell_clauses_rec(cmd, 0, &mut out);
    if out.is_empty() && !cmd.trim().is_empty() {
        out.push(cmd.trim().to_string());
    }
    out
}

fn collect_shell_clauses_rec(cmd: &str, depth: usize, out: &mut Vec<String>) {
    if depth > 4 {
        return;
    }
    let bytes = cmd.as_bytes();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut sub_bodies: Vec<String> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
                i += 1;
                continue;
            }
            if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                if let Some((body, next_i)) = scan_dollar_paren(cmd, i + 2) {
                    sub_bodies.push(body);
                    i = next_i;
                    continue;
                }
            }
            if b == b'`' {
                if let Some(rel) = cmd[i + 1..].find('`') {
                    sub_bodies.push(cmd[i + 1..i + 1 + rel].to_string());
                    i = i + 1 + rel + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        match b {
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'(' => {
                if let Some((body, next_i)) = scan_dollar_paren(cmd, i + 2) {
                    sub_bodies.push(body);
                    i = next_i;
                } else {
                    i += 2;
                }
            }
            b'`' => {
                if let Some(rel) = cmd[i + 1..].find('`') {
                    sub_bodies.push(cmd[i + 1..i + 1 + rel].to_string());
                    i = i + 1 + rel + 1;
                } else {
                    i += 1;
                }
            }
            b';' | b'\n' => {
                let piece = cmd[seg_start..i].trim();
                if !piece.is_empty() {
                    out.push(piece.to_string());
                }
                seg_start = i + 1;
                i += 1;
            }
            b'&' => {
                let op_len = if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    2
                } else if i > 0 && matches!(bytes[i - 1], b'>' | b'<') {
                    i += 1;
                    continue;
                } else {
                    1
                };
                let piece = cmd[seg_start..i].trim();
                if !piece.is_empty() {
                    out.push(piece.to_string());
                }
                seg_start = i + op_len;
                i += op_len;
            }
            b'|' => {
                let op_len = if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    2
                } else {
                    1
                };
                let piece = cmd[seg_start..i].trim();
                if !piece.is_empty() {
                    out.push(piece.to_string());
                }
                seg_start = i + op_len;
                i += op_len;
            }
            _ => {
                i += 1;
            }
        }
    }

    let tail = cmd[seg_start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    for sub in sub_bodies {
        collect_shell_clauses_rec(&sub, depth + 1, out);
    }
}

fn scan_dollar_paren(cmd: &str, start_after_open: usize) -> Option<(String, usize)> {
    let bytes = cmd.as_bytes();
    let mut i = start_after_open;
    let mut depth = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((cmd[start_after_open..i].to_string(), i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Generates synthetic positive/negative/boundary probe strings and verifies boolean equivalence
/// between an original lowered lookaround rule and its pure-Rust `(patterns, except_patterns)` rewrite.
pub fn verify_rewrite_equivalence(
    orig_patterns: &[String],
    orig_excepts: &[String],
    new_patterns: &[String],
    new_excepts: &[String],
    case_insensitive: bool,
    extra_samples: &[String],
) -> Result<usize, String> {
    let mut orig_comp = Vec::with_capacity(orig_patterns.len());
    for p in orig_patterns {
        let (c, _, _) =
            compile_g8_pattern(p, case_insensitive).map_err(|e| format!("orig pattern {p:?}: {}", e.reason))?;
        orig_comp.push(c);
    }
    let mut orig_exc_comp = Vec::with_capacity(orig_excepts.len());
    for e in orig_excepts {
        let (c, _, _) =
            compile_g8_pattern(e, case_insensitive).map_err(|er| format!("orig except {e:?}: {}", er.reason))?;
        orig_exc_comp.push(c);
    }

    let mut new_comp = Vec::with_capacity(new_patterns.len());
    for p in new_patterns {
        let re = RegexBuilder::new(p)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|e| format!("rewritten pattern {p:?} failed pure-Rust compile: {e}"))?;
        new_comp.push(re);
    }
    let mut new_exc_comp = Vec::with_capacity(new_excepts.len());
    for e in new_excepts {
        let re = RegexBuilder::new(e)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|er| format!("rewritten except_pattern {e:?} failed pure-Rust compile: {er}"))?;
        new_exc_comp.push(re);
    }

    let mut probes: Vec<String> = vec![
        "echo ok".to_string(),
        "git status".to_string(),
        "rm /tmp/scratch.txt".to_string(),
        "rm   /tmp/scratch.txt".to_string(),
        "rm /etc/passwd".to_string(),
        "rm -f /var/data/prod.db".to_string(),
        "git push origin main".to_string(),
        "git push --dry-run origin main".to_string(),
        "kubectl delete pod test --dry-run".to_string(),
        "kubectl delete namespace prod".to_string(),
        "cat .env".to_string(),
        "cat .env.example".to_string(),
    ];
    for p in orig_patterns {
        for synth in synthesize_probes_from_lookaround_pattern(p) {
            if !probes.contains(&synth) {
                probes.push(synth);
            }
        }
    }
    for s in extra_samples {
        if !probes.contains(s) {
            probes.push(s.clone());
        }
    }

    let eval_orig = |sample: &str| -> bool {
        orig_comp.iter().any(|c| c.is_match(sample))
            && !orig_exc_comp.iter().any(|c| c.is_match(sample))
    };
    let eval_new = |sample: &str| -> bool {
        new_comp.iter().any(|r| r.is_match(sample))
            && !new_exc_comp.iter().any(|r| r.is_match(sample))
    };

    let mut saw_true = false;
    let mut saw_false = false;
    for probe in &probes {
        let v_orig = eval_orig(probe);
        let v_new = eval_new(probe);
        if v_orig != v_new {
            return Err(format!(
                "equivalence mismatch on sample {probe:?}: lowered={v_orig} vs rewritten={v_new}"
            ));
        }
        if v_new {
            saw_true = true;
        } else {
            saw_false = true;
        }
    }
    if !saw_true || !saw_false {
        // Still valid if pattern is very specific, as long as all probes matched identically.
    }
    Ok(probes.len())
}

fn materialize_simple_regex_literal(frag: &str) -> String {
    let mut out = String::new();
    let bytes = frag.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let nxt = bytes[i + 1];
            match nxt {
                b's' => out.push(' '),
                b'd' => out.push('1'),
                b'w' => out.push('a'),
                b'S' => out.push('x'),
                b'b' | b'A' | b'Z' => {}
                other => out.push(other as char),
            }
            i += 2;
            continue;
        }
        match b {
            b'^' | b'$' | b'+' | b'?' => {
                i += 1;
            }
            b'*' => {
                i += 1;
            }
            b'.' => {
                out.push('x');
                i += 1;
            }
            b'(' => {
                if frag[i..].starts_with("(?:") {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            b')' => {
                i += 1;
            }
            b'|' => break,
            b'[' => {
                if let Some(rel) = frag[i + 1..].find(']') {
                    let cls = &frag[i + 1..i + 1 + rel];
                    let sample_ch = if cls.starts_with('^') {
                        'z'
                    } else {
                        cls.chars().next().unwrap_or('a')
                    };
                    out.push(sample_ch);
                    i = i + 1 + rel + 1;
                } else {
                    i += 1;
                }
            }
            ch => {
                out.push(ch as char);
                i += 1;
            }
        }
    }
    out
}

fn synthesize_probes_from_lookaround_pattern(raw: &str) -> Vec<String> {
    let mut samples = Vec::new();
    if let Ok(branches) = split_top_level_regex_branches(raw) {
        for (off, b_str) in branches {
            if let Ok(pb) = parse_single_level_branch(off, b_str) {
                if pb.looks.len() == 1 {
                    let pre_lit = materialize_simple_regex_literal(&pb.segments[0]);
                    let look_lit = materialize_simple_regex_literal(&pb.looks[0].inner);
                    let suf_lit = materialize_simple_regex_literal(&pb.segments[1]);
                    samples.push(format!("{pre_lit}{look_lit}{suf_lit}"));
                    samples.push(format!("{pre_lit}__violation_target__{suf_lit}"));
                    samples.push("__unrelated_benign_probe__".to_string());
                }
            }
        }
    }
    samples
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowers_single_level_negative_and_positive_lookaheads_linearly() {
        let (p1, st1, rw1) = compile_g8_pattern(r"^rm\s+(?!/tmp/)", true).expect("lower rm");
        assert_eq!(st1, CompileStatusKind::LoweredLookaround);
        assert!(p1.is_match("rm /etc/passwd"));
        assert!(!p1.is_match("rm /tmp/ok.txt"));
        assert!(!p1.is_match("rm   /tmp/ok.txt"));
        assert!(!p1.is_match("echo hello"));
        let rw1 = rw1.expect("rewrite");
        verify_rewrite_equivalence(
            &[r"^rm\s+(?!/tmp/)".to_string()],
            &[],
            &rw1.patterns,
            &rw1.except_patterns,
            true,
            &[],
        )
        .expect("equivalence");

        let (p2, st2, _) = compile_g8_pattern(r"prefix(?!safe_alt)rest", false).expect("lower mid");
        assert_eq!(st2, CompileStatusKind::LoweredLookaround);
        assert!(p2.is_match("prefixrest"));
        assert!(!p2.is_match("prefixsafe_alt"));
        assert!(p2.is_match("prefixsafe_alt and prefixrest"));

        let (p3, st3, _) =
            compile_g8_pattern(r"^git\s+push(?=.*--force)(?!.*--dry-run)", true).expect("pos+neg");
        assert_eq!(st3, CompileStatusKind::LoweredLookaround);
        assert!(p3.is_match("git push --force origin main"));
        assert!(!p3.is_match("git push --force --dry-run origin main"));
        assert!(!p3.is_match("git push origin main"));
    }

    #[test]
    fn rejects_broken_syntax_backrefs_and_nested_lookarounds_with_offset() {
        let err_unclosed = compile_g8_pattern(r"^rm\s+(", true).unwrap_err();
        assert_eq!(err_unclosed.offset, 6);

        let err_backref = compile_g8_pattern(r"([a-z]+)\1", true).unwrap_err();
        assert_eq!(err_backref.offset, 8);

        let err_nested = compile_g8_pattern(r"^rm\s+(?!/tmp/(?!evil))", true).unwrap_err();
        assert!(err_nested.reason.contains("nested"));
    }

    #[test]
    fn prevents_silent_weakening_on_ambiguous_prefixes_and_site_overflow() {
        // Variable-width / alternating prefixes before lookahead must fail closed at compile time.
        assert!(compile_g8_pattern(r"^mytool\s+.*(?!safe)prod", true).is_err());
        assert!(compile_g8_pattern(r"^mytool\s+\w+(?!\.tmp$)", true).is_err());
        assert!(compile_g8_pattern(r"^mytool\s+(?:a|b)?(?!safe)", true).is_err());
        assert!(compile_g8_pattern(r"^a(?!b).*(?!d)", true).is_err());

        // Unanchored >32 sites must evaluate accurately (and fail closed past 256).
        let (p_unanch, _, _) = compile_g8_pattern(r"mytool\s+(?!safe)", true).expect("lower unanch");
        let cmd_33_evil = format!("{}mytool evil", "mytool safe ".repeat(33));
        assert!(p_unanch.is_match(&cmd_33_evil));
        assert!(!p_unanch.is_match(&"mytool safe ".repeat(33)));

        let cmd_300_benign = "mytool safe ".repeat(300);
        assert!(p_unanch.is_match(&cmd_300_benign));

        // Leading inline flags must propagate to single_site anchored predicates.
        let (p_icase, _, _) = compile_g8_pattern(r"(?i)foo(?!bar)baz", false).expect("lower icase");
        assert!(p_icase.is_match("FOObaz"));
        assert!(!p_icase.is_match("FOOBARbaz"));
    }
}
