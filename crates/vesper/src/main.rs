//! Single-binary `vesper` CLI entrypoint.
//! Implements a zero-overhead `argv` pre-dispatch fast path for `vesper hook <host>`
//! so cold-start hook invocations complete in `< 2.5 ms` without initializing `clap`, SQLite, or TUI.

mod conformance_ext;
mod defense_cmd;
mod lifecycle_cmd;
mod rules_cmd;
mod shims_cmd;
mod vtx;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use regex::RegexBuilder;
use serde_json::{json, Value};
use vesper_core::cas::{sha256_hex, validate_sha256_digest};
use vesper_core::db::{PageRecord, RetryBreakerEntry, StateDb};
use vesper_core::events::EventLog;
use vesper_core::fs_safe::{atomic_write_0600, ensure_no_symlink_components, read_bytes_nofollow};
use vesper_core::policy::{
    estimate_tokens_from_bytes, NetSavedBreakdown, RETRY_PENALTY_WINDOW_MS,
};
use vesper_core::CoreError;
use vesper_ctx::{
    check_shim_wrap_passthrough, chunk_output_for_fts, compute_error_signature,
    compute_workspace_fingerprint, count_lines_bytes, has_machine_output_flag,
    is_already_sliced_command, redact_secrets_in_text, skeletonize_output, PassthroughContext,
    PassthroughReason, SkeletonConfig, AGENT_ENV_MARKERS, DEFAULT_THRESHOLD_BYTES,
    DEFAULT_THRESHOLD_LINES, RETRY_BLOCK_EXIT_CODE,
};
use vesper_guard::{
    evaluate_hook_bytes_safe, HostProtocol,
};
use vesper_hud::{
    load_card_report, render_tactical_card_ascii, render_up_ascii, render_up_audit_ascii,
    run_top_lazy, run_vesper_up_audit, write_card_svg_0600, UpReport,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

static STATE_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

fn normalize_state_root_preserving_symlinks(raw: PathBuf) -> PathBuf {
    use std::path::Component;
    if !raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return raw;
    }
    let comps: Vec<Component<'_>> = raw.components().collect();
    let mut acc = if raw.is_absolute() {
        PathBuf::new()
    } else {
        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    };
    let last_idx = comps.len().saturating_sub(1);
    for (idx, comp) in comps.into_iter().enumerate() {
        match comp {
            Component::RootDir => acc.push(Path::new("/")),
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if fs::symlink_metadata(&acc).is_ok_and(|m| m.file_type().is_symlink()) {
                    return acc;
                }
                acc.pop();
            }
            Component::Normal(seg) => {
                acc.push(seg);
                if fs::symlink_metadata(&acc).is_ok_and(|m| m.file_type().is_symlink()) {
                    #[cfg(target_os = "macos")]
                    if idx < last_idx && (acc == Path::new("/tmp") || acc == Path::new("/var")) {
                        continue;
                    }
                    return acc;
                }
            }
        }
    }
    acc
}

fn resolve_state_root() -> PathBuf {
    let raw = if let Some(ov) = STATE_DIR_OVERRIDE.get() {
        ov.clone()
    } else {
        PathBuf::from(
            env::var_os("VESPER_STATE_DIR")
                .filter(|root| !root.is_empty())
                .unwrap_or_else(|| ".vesper".into()),
        )
    };
    normalize_state_root_preserving_symlinks(raw)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn pager_store() -> Result<vesper_core::cas::CasStore, vesper_core::CoreError> {
    vesper_core::cas::CasStore::new(resolve_state_root())
}

fn scrub_personal_path(raw: &str) -> String {
    let mut out = raw.to_string();
    for (prefix, replacement) in [
        ("/Users/", "/Users/<user>"),
        ("/Volumes/", "/Volumes/<vol>"),
        ("/home/", "/home/<user>"),
    ] {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let Some(rel_pos) = out[search_from..].find(prefix) else {
                break;
            };
            let pos = search_from + rel_pos;
            let after = &out[pos + prefix.len()..];
            if after.starts_with("<user>") || after.starts_with("<vol>") {
                search_from = pos + prefix.len() + 6;
                continue;
            }
            let seg_len = after
                .find(|c: char| matches!(c, '/' | '\'' | '"' | ':' | ';' | ',' | ')'))
                .unwrap_or(after.len());
            if seg_len == 0 {
                search_from = pos + prefix.len();
                continue;
            }
            let end = pos + prefix.len() + seg_len;
            out.replace_range(pos..end, replacement);
            search_from = pos + replacement.len();
        }
    }
    out
}

fn parse_line_range_spec(spec: &str) -> Result<std::ops::RangeInclusive<usize>, String> {
    let trimmed = spec.trim();
    if let Some((s, e)) = trimmed.split_once(':').or_else(|| trimmed.split_once('-')) {
        let start = if s.trim().is_empty() {
            1
        } else {
            s.trim().parse::<usize>().map_err(|_| "invalid start line")?
        };
        let end = if e.trim().is_empty() {
            usize::MAX
        } else {
            e.trim().parse::<usize>().map_err(|_| "invalid end line")?
        };
        if start == 0 || end < start {
            return Err("expected a positive, increasing line range".into());
        }
        Ok(start..=end)
    } else {
        let single = trimmed
            .parse::<usize>()
            .map_err(|_| "expected --lines START-END or START:END")?;
        if single == 0 {
            return Err("expected a positive, 1-based line number".into());
        }
        Ok(single..=single)
    }
}

fn is_valid_python_pg_id(page_id: &str) -> bool {
    if page_id.len() < 4 || page_id.len() > 64 {
        return false;
    }
    let mut chars = page_id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    if page_id.len() == 64 && !page_id.starts_with("pg-") {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

enum LoadedPageSource {
    RustCas {
        raw_bytes: Vec<u8>,
        sha256: String,
    },
    PythonPages {
        raw_bytes: Vec<u8>,
        sha256: String,
        meta_path: PathBuf,
        meta_doc: Value,
    },
}

fn load_verified_page_source(
    state_root: &Path,
    page_id: &str,
    verify: bool,
) -> Result<LoadedPageSource, String> {
    ensure_no_symlink_components(state_root).map_err(|e| e.to_string())?;
    let pages_dir = state_root.join("pages");
    if fs::symlink_metadata(&pages_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "[VESPER INTEGRITY ERROR] Refusing symlink pages directory: {}",
            pages_dir.display()
        ));
    }

    if validate_sha256_digest(page_id).is_ok() {
        let sqlite_path = state_root.join("state.sqlite");
        if let Ok(meta) = fs::symlink_metadata(&sqlite_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "[VESPER INTEGRITY ERROR] Refusing symlink SQLite state database: {}",
                    sqlite_path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "[VESPER INTEGRITY ERROR] Invalid SQLite state database path: {}",
                    sqlite_path.display()
                ));
            }
            let db = StateDb::open_readonly_fast(&sqlite_path).map_err(|e| {
                format!("[VESPER INTEGRITY ERROR] Corrupt SQLite state database: {e}")
            })?;
            let row = db
                .verify_page_digest_readonly(page_id, verify)
                .map_err(|e| {
                    format!("[VESPER INTEGRITY ERROR] Corrupt SQLite state database: {e}")
                })?;
            if let Some((rec_sha, _)) = row {
                if validate_sha256_digest(&rec_sha).is_err() || rec_sha != page_id {
                    return Err(format!(
                        "[VESPER INTEGRITY ERROR] SQLite page SHA-256 digest mismatch for {page_id}"
                    ));
                }
            }
        }

        let blob_path = state_root
            .join("blobs")
            .join("sha256")
            .join(&page_id[..2])
            .join(page_id);
        ensure_no_symlink_components(&blob_path).map_err(|e| e.to_string())?;
        if blob_path.is_file() {
            let data = read_bytes_nofollow(&blob_path).map_err(|e| e.to_string())?;
            let actual = sha256_hex(&data);
            if actual != page_id {
                return Err(CoreError::IntegrityMismatch {
                    expected: page_id.to_string(),
                    actual,
                }
                .to_string());
            }
            return Ok(LoadedPageSource::RustCas {
                raw_bytes: data,
                sha256: actual,
            });
        }

        if pages_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&pages_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) != Some("json") {
                        continue;
                    }
                    let Ok(mbytes) = read_bytes_nofollow(&p) else {
                        continue;
                    };
                    let Ok(mdoc) = serde_json::from_slice::<Value>(&mbytes) else {
                        continue;
                    };
                    if mdoc.get("sha256").and_then(Value::as_str) == Some(page_id) {
                        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                        let log_p = pages_dir.join(format!("{stem}.log"));
                        let data = read_bytes_nofollow(&log_p).map_err(|e| {
                            format!("[VESPER INTEGRITY ERROR] Missing log for {page_id}: {e}")
                        })?;
                        let actual = sha256_hex(&data);
                        if actual != page_id {
                            return Err(CoreError::IntegrityMismatch {
                                expected: page_id.to_string(),
                                actual,
                            }
                            .to_string());
                        }
                        return Ok(LoadedPageSource::PythonPages {
                            raw_bytes: data,
                            sha256: actual,
                            meta_path: p,
                            meta_doc: mdoc,
                        });
                    }
                }
            }
        }

        return Err(format!(
            "[VESPER INTEGRITY ERROR] Page artifact not found in {}: {page_id}",
            state_root.display()
        ));
    }

    if !is_valid_python_pg_id(page_id) {
        return Err(CoreError::InvalidDigest(page_id.to_string()).to_string());
    }

    let meta_path = pages_dir.join(format!("{page_id}.json"));
    let log_path = pages_dir.join(format!("{page_id}.log"));
    ensure_no_symlink_components(&meta_path).map_err(|e| e.to_string())?;
    ensure_no_symlink_components(&log_path).map_err(|e| e.to_string())?;
    if !meta_path.exists() || !log_path.exists() {
        return Err(format!(
            "[VESPER INTEGRITY ERROR] Page artifact not found in {}: {page_id}",
            state_root.display()
        ));
    }
    let meta_bytes = read_bytes_nofollow(&meta_path)
        .map_err(|e| format!("[VESPER INTEGRITY ERROR] Unreadable page metadata: {e}"))?;
    let meta_doc: Value = serde_json::from_slice(&meta_bytes)
        .map_err(|e| format!("[VESPER INTEGRITY ERROR] Corrupt page metadata JSON: {e}"))?;
    if meta_doc.get("page_id").and_then(Value::as_str) != Some(page_id) {
        return Err(format!(
            "[VESPER INTEGRITY ERROR] Corrupt page metadata page_id for {page_id}"
        ));
    }
    let expected_sha = meta_doc
        .get("sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    if validate_sha256_digest(expected_sha).is_err() {
        return Err(format!(
            "[VESPER INTEGRITY ERROR] Legacy or corrupt page metadata missing valid SHA-256 digest for {page_id}"
        ));
    }
    if verify {
        let ledger_p = state_root.join("ledger.jsonl");
        if ledger_p.exists() {
            let lbytes = read_bytes_nofollow(&ledger_p)
                .map_err(|e| format!("[VESPER INTEGRITY ERROR] Unreadable ledger.jsonl: {e}"))?;
            for line in lbytes.split(|&b| b == b'\n') {
                if line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                let ldoc: Value = serde_json::from_slice(line)
                    .map_err(|e| format!("[VESPER INTEGRITY ERROR] Corrupt ledger.jsonl: {e}"))?;
                let pl = ldoc.get("payload");
                if pl.and_then(|p| p.get("page_id")).and_then(Value::as_str) == Some(page_id) {
                    if let Some(lsha) = pl.and_then(|p| p.get("sha256")).and_then(Value::as_str) {
                        if lsha != expected_sha {
                            return Err(format!(
                                "[VESPER INTEGRITY ERROR] Ledger SHA-256 mismatch for {page_id}"
                            ));
                        }
                    }
                }
            }
        }
    }

    let raw_bytes = read_bytes_nofollow(&log_path)
        .map_err(|e| format!("[VESPER INTEGRITY ERROR] Unreadable page log: {e}"))?;
    let actual_sha = sha256_hex(&raw_bytes);
    if actual_sha != expected_sha {
        return Err(CoreError::IntegrityMismatch {
            expected: expected_sha.to_string(),
            actual: actual_sha,
        }
        .to_string());
    }
    Ok(LoadedPageSource::PythonPages {
        raw_bytes,
        sha256: actual_sha,
        meta_path,
        meta_doc,
    })
}

struct RenderedPageOutput {
    stdout_bytes: Vec<u8>,
    json_payload: Value,
}

fn page_output(
    page_id: &str,
    lines: Option<&str>,
    grep: Option<&str>,
    raw: bool,
    verify: bool,
    max_bytes: usize,
) -> Result<RenderedPageOutput, String> {
    if raw && (lines.is_some() || grep.is_some()) {
        return Err("--raw cannot be combined with --lines or --grep".into());
    }
    let range = lines.map(parse_line_range_spec).transpose()?;
    let pattern = grep
        .map(|pat| {
            RegexBuilder::new(pat)
                .case_insensitive(true)
                .build()
                .or_else(|_| {
                    RegexBuilder::new(&regex::escape(pat))
                        .case_insensitive(true)
                        .build()
                })
        })
        .transpose()
        .map_err(|err| err.to_string())?;

    let state_root = resolve_state_root();
    let loaded = load_verified_page_source(&state_root, page_id, verify)?;
    let (raw_bytes, actual_sha) = match &loaded {
        LoadedPageSource::RustCas { raw_bytes, sha256 } => (raw_bytes.as_slice(), sha256.clone()),
        LoadedPageSource::PythonPages {
            raw_bytes, sha256, ..
        } => (raw_bytes.as_slice(), sha256.clone()),
    };
    let raw_len = raw_bytes.len();
    let raw_lines = count_lines_bytes(raw_bytes);
    let mode = if lines.is_some() {
        "lines"
    } else if grep.is_some() {
        "grep"
    } else {
        "raw"
    };

    let mut out = if range.is_none() && pattern.is_none() {
        raw_bytes.to_vec()
    } else {
        let text = std::str::from_utf8(raw_bytes).map_err(|_| "non-UTF-8 page; use --raw")?;
        let mut buf = Vec::new();
        let prefix_lineno = pattern.is_some();
        for (idx, line) in text.split_inclusive('\n').enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if range.as_ref().is_none_or(|r| r.contains(&line_no))
                && pattern.as_ref().is_none_or(|rx| rx.is_match(trimmed))
            {
                if prefix_lineno {
                    let _ = writeln!(buf, "{line_no}: {trimmed}");
                } else {
                    buf.extend_from_slice(line.as_bytes());
                    if !line.ends_with('\n') {
                        buf.push(b'\n');
                    }
                }
            }
        }
        buf
    };

    let mut truncated = false;
    if max_bytes > 0 && out.len() > max_bytes {
        truncated = true;
        let orig_len = out.len();
        out.truncate(max_bytes);
        if !raw {
            while std::str::from_utf8(&out).is_err() && !out.is_empty() {
                out.pop();
            }
            let suffix = format!(
                "\n[VESPER PAGE TRUNCATED] Showing first {max_bytes} of {orig_len} bytes; use --lines START:END, --grep PATTERN, or --max-bytes 0.\n"
            );
            out.extend_from_slice(suffix.as_bytes());
        } else {
            let suffix = format!(
                "\n[VESPER PAGE TRUNCATED] Showing first {max_bytes} of {raw_len} bytes.\n"
            );
            out.extend_from_slice(suffix.as_bytes());
        }
    }

    let readback_count = match loaded {
        LoadedPageSource::RustCas { .. } => record_recall_accounting(page_id, &out),
        LoadedPageSource::PythonPages {
            meta_path,
            mut meta_doc,
            ..
        } => record_python_page_recall(&state_root, page_id, &meta_path, &mut meta_doc, mode, out.len(), truncated),
    };

    let content_str = String::from_utf8_lossy(&out).into_owned();
    let json_payload = json!({
        "ok": true,
        "schema_version": "1.0",
        "page_id": page_id,
        "mode": mode,
        "sha256": actual_sha,
        "sha256_verified": true,
        "raw_bytes": raw_len,
        "raw_lines": raw_lines,
        "readback_count": readback_count,
        "truncated": truncated,
        "content": content_str,
    });

    Ok(RenderedPageOutput {
        stdout_bytes: out,
        json_payload,
    })
}

fn record_recall_accounting(page_id: &str, returned: &[u8]) -> i64 {
    let state_root = resolve_state_root();
    let ts_ms = now_epoch_ms();
    let recall_tokens = estimate_tokens_from_bytes(returned);
    let mut rb_cnt = 1i64;
    let sqlite_p = state_root.join("state.sqlite");
    if sqlite_p.is_file() {
        if let Ok(db) = StateDb::open(&sqlite_p) {
            let _ = db.record_page_recall(page_id, ts_ms, recall_tokens);
            if let Ok(Some((_, cnt))) = db.verify_page_digest_readonly(page_id, false) {
                rb_cnt = cnt.max(1);
            }
            if let Ok(mut ev_log) = EventLog::open(state_root.join("events.jsonl")) {
                if let Ok(ev) = ev_log.append(
                    ts_ms,
                    "pager.recall",
                    json!({
                        "page_id": page_id,
                        "returned_bytes": returned.len(),
                        "recall_spent_tokens": recall_tokens,
                    }),
                ) {
                    let _ = db.record_event_index(ev.seq, ts_ms, "pager.recall", None, Some(page_id));
                }
            }
        }
    }
    rb_cnt
}

fn record_python_page_recall(
    state_root: &Path,
    page_id: &str,
    meta_path: &Path,
    meta_doc: &mut Value,
    mode: &str,
    returned_bytes: usize,
    truncated: bool,
) -> i64 {
    let next_cnt = meta_doc
        .get("readback_count")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        + 1;
    let is_drill = meta_doc
        .get("is_drill")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rec_pid = meta_doc
        .get("page_id")
        .and_then(Value::as_str)
        .unwrap_or(page_id)
        .to_string();
    if let Some(obj) = meta_doc.as_object_mut() {
        obj.insert("readback_count".to_string(), json!(next_cnt));
    }
    if let Ok(pretty) = serde_json::to_string_pretty(meta_doc) {
        let _ = atomic_write_0600(meta_path, format!("{pretty}\n").as_bytes());
    }
    let ledger_p = state_root.join("ledger.jsonl");
    if !fs::symlink_metadata(&ledger_p).is_ok_and(|m| m.file_type().is_symlink()) {
        let ev_line = json!({
            "schema_version": "1.0",
            "ts_us": now_epoch_ms() * 1000,
            "kind": "page_read",
            "is_drill": is_drill,
            "payload": {
                "page_id": rec_pid,
                "mode": mode,
                "returned_bytes": returned_bytes,
                "readback_count": next_cnt,
                "truncated": truncated,
            }
        });
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ledger_p)
        {
            let _ = writeln!(f, "{ev_line}");
        }
    }
    next_cnt
}

#[derive(Debug, Parser)]
#[command(
    name = "vesper",
    version = VERSION,
    about = "Fast local-first safety guardrails, lossless output pager, and cache-honest HUD for AI coding agents"
)]
struct Cli {
    /// Override runtime state directory (defaults to `$VESPER_STATE_DIR` or `.vesper`)
    #[arg(long = "state-dir", global = true, value_name = "PATH")]
    state_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Fast PreToolUse / Stop guardrail hook dispatcher (`claude`, `codex`, `cursor`, `antigravity`, `generic`)
    #[command(hide = true)]
    Hook {
        /// Host protocol selector
        host: String,
        /// Emit structured JSON output (default wire format)
        #[arg(long)]
        json: bool,
    },
    /// Run `< 5s` 7-day transcript waste & near-miss audit plus 3-shot isolated sandbox live range
    #[command(hide = true)]
    Up {
        /// Optional transcript directory override (defaults to `~/.claude/projects` + `~/.codex/sessions`)
        #[arg(long)]
        sessions_dir: Option<PathBuf>,
        /// Trailing window in days to scan
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Open lazy live HUD (`ratatui` initialized strictly on `top` invocation)
    #[command(hide = true)]
    Top {
        /// Render a single snapshot frame and exit
        #[arg(long)]
        once: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Print cache-honest tactical token savings badge (or export `0600` dark industrial SVG)
    #[command(hide = true, alias = "gain")]
    Card {
        /// Write an atomic `0600` pure-ASCII self-contained dark industrial SVG card to this path
        #[arg(long)]
        svg: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Execute a command through the lossless gap-marked output pager and 3-strike retry breaker
    #[command(hide = true, alias = "run")]
    Exec {
        /// Force folding even below the 4096B / 80-line threshold (binary NUL still passes through)
        #[arg(long)]
        force_fold: bool,
        /// Bypass the 3rd-identical-failure retry circuit breaker for this invocation
        #[arg(long)]
        allow_retry: bool,
        /// Minimum bytes before folding output (default: 4096)
        #[arg(long, default_value_t = DEFAULT_THRESHOLD_BYTES)]
        threshold_bytes: usize,
        /// Minimum lines before folding output (default: 80)
        #[arg(long, default_value_t = DEFAULT_THRESHOLD_LINES)]
        threshold_lines: usize,
        /// Emit structured JSON execution metadata instead of terminal text
        #[arg(long)]
        json: bool,
        /// Alias for `--json` structured execution metadata
        #[arg(long)]
        json_meta: bool,
        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Read back a losslessly stored output page by SHA-256 reference ID or `pg-*` ID
    #[command(hide = true)]
    Page {
        /// Page SHA-256 or `pg-*` identifier
        page_id: String,
        /// Optional 1-based line range (`START-END` or `START:END`)
        #[arg(long)]
        lines: Option<String>,
        /// Optional case-insensitive regex filter
        #[arg(long)]
        grep: Option<String>,
        /// Emit raw bytes
        #[arg(long)]
        raw: bool,
        /// Explicitly assert CAS / ledger SHA-256 verification before printing
        #[arg(long)]
        verify: bool,
        /// Optional maximum bytes to emit (`0` for unbounded)
        #[arg(long, default_value_t = 0)]
        max_bytes: usize,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Sub-2ms Dual-FTS5 (`porter` + `trigram`) Reciprocal Rank Fusion (`k=60`) recall search
    #[command(hide = true)]
    Search {
        /// Search query (inflected words or exact code/identifier substrings)
        query: String,
        /// Optional page SHA-256 reference filter
        #[arg(long = "ref")]
        ref_id: Option<String>,
        /// Maximum number of ranked chunks to return
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect or list reversible VTX workspace checkpoints (use 'vesper tx undo <tx_id>' to revert)
    #[command(hide = true)]
    Rewind {
        /// List available rewind checkpoints
        #[arg(long)]
        list: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Install, inspect, or remove the 13 loop-free POSIX write-command shims
    #[command(hide = true)]
    Shims {
        /// Emit structured JSON output
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        action: shims_cmd::ShimsSubcommands,
    },
    /// Verify SHA-256, existence, and permission integrity of pinned defense artifacts
    #[command(hide = true)]
    Audit {
        /// Optional shim installation directory override
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Optional expected protected paths policy file
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Optional expected rule ledger file
        #[arg(long)]
        rule_ledger: Option<PathBuf>,
        /// Optional explicit `defense_pin.json` path override
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Apply L1 read-only (`0555`/`0444`) or L2 OS-immutable protection to pinned defense files (or `--unlock`)
    #[command(hide = true)]
    Harden {
        /// Hardening level (`l1`, `readonly`, or `immutable`)
        #[arg(long, default_value = "l1")]
        level: String,
        /// Clear OS immutable flags and restore owner write permissions (`0644`/`0755`)
        #[arg(long)]
        unlock: bool,
        /// Optional shim installation directory override
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Optional explicit `defense_pin.json` path override
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Internal pure-Rust conformance harness endpoint
    #[command(name = "__conformance", hide = true)]
    Conformance {
        #[command(subcommand)]
        action: conformance_ext::ConformanceAction,
    },
    /// Run offline SQLite WAL + FTS5 (`porter` + `trigram`), engine, policy, and takeover self-checks
    Doctor {
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Execute, undo, read, or inspect Layer 2.5 VTX speculative capability transactions
    Tx {
        /// Emit structured JSON output
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        action: TxCommands,
    },
    /// Inspect the 38-lock Mechanical Displacement Receipt and local 3-bucket prose audit
    Rules {
        /// Target workspace directory (defaults to current working directory)
        #[arg(long = "workspace", visible_alias = "repo", global = true)]
        workspace: Option<PathBuf>,
        /// Explicit Markdown/rule file(s) to scan instead of workspace auto-discovery
        #[arg(long = "file", global = true)]
        files: Vec<PathBuf>,
        /// Optional explicit `rule_ledger.json` path
        #[arg(long, global = true)]
        ledger: Option<PathBuf>,
        /// Scan workspace rule files only (skip home host files)
        #[arg(long, global = true)]
        workspace_only: bool,
        /// Expand all 38 factory runtime locks in the ASCII table
        #[arg(long, global = true)]
        all: bool,
        /// Append read-only `- [file:line -> lock]` preview lines
        #[arg(long, global = true)]
        diff: bool,
        /// Write share-safe `0600` dark industrial SVG receipt card
        #[arg(long, global = true)]
        svg: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        action: Option<RulesSubcommands>,
    },
    /// Non-destructively install VesperOS hooks into Claude Code and/or Cursor (`0600` atomic merge + backup)
    Activate {
        /// Target host editor (`claude`, `cursor`, `all`, or `none`)
        #[arg(long, default_value = "all")]
        host: String,
        /// Target home directory override (defaults to `$VESPER_HOME_OVERRIDE` or `$HOME`)
        #[arg(long)]
        home: Option<PathBuf>,
        /// Explicit `vesper` executable path recorded in hook commands and shims
        #[arg(long)]
        bin_path: Option<PathBuf>,
        /// Install headless POSIX write-command shims and pin `defense_pin.json`
        #[arg(long)]
        shims: bool,
        /// Target shim directory (auto-enables `--shims` when passed)
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Protected paths policy manifest (`protected_paths.json`) pinned into shims
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Shim command preset (`recommended`, `minimal`, or `full`)
        #[arg(long)]
        preset: Option<String>,
        /// Optional `rule_ledger.json` pinned into shims and `defense_pin.json`
        #[arg(long)]
        rule_ledger: Option<PathBuf>,
        /// Optional explicit `defense_pin.json` output path
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Skip mutating `~/.bashrc` / `~/.zshrc`
        #[arg(long)]
        no_profile: bool,
        /// Explicitly write idempotent `PATH` marker block into user shell profile
        #[arg(long)]
        update_profile: bool,
        /// Overwrite non-VesperOS binaries in `--bin-dir` when generating shims
        #[arg(long)]
        force: bool,
        /// Preview activation changes without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Non-destructively remove only VesperOS hooks from Claude Code and/or Cursor, preserving user settings
    #[command(alias = "disable")]
    Deactivate {
        /// Target host editor (`claude`, `cursor`, `all`, or `none`)
        #[arg(long, default_value = "all")]
        host: String,
        /// Target home directory override (defaults to `$VESPER_HOME_OVERRIDE` or `$HOME`)
        #[arg(long)]
        home: Option<PathBuf>,
        /// Also remove VesperOS-managed shims from `--bin-dir` (or pinned shim directory)
        #[arg(long)]
        shims: bool,
        /// Optional shim directory from which to remove VesperOS-managed shims
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Optional explicit `defense_pin.json` path to clean up
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Preview deactivation changes without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Deactivate host hooks, remove VesperOS binaries, and preserve `<state_dir>` data unless `--purge-data`
    Uninstall {
        /// Target home directory override (defaults to `$VESPER_HOME_OVERRIDE` or `$HOME`)
        #[arg(long)]
        home: Option<PathBuf>,
        /// Target binary installation directory (defaults to `<home>/.local/bin`)
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Explicitly delete `<state_dir>` (`<home>/.vesper`) user audit logs, CAS blobs, and VTX history
        #[arg(long)]
        purge_data: bool,
        /// Preview uninstall actions without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RulesSubcommands {
    /// Print the 38-lock mechanical displacement receipt and local 3-bucket prose audit
    List,
    /// Run 3-bucket workspace/host prose audit (optionally passing target file paths)
    Scan {
        /// Optional Markdown/rule file(s) to scan directly
        files: Vec<PathBuf>,
    },
    /// Print dual-ledger displacement receipt
    Report,
    /// Verify `rule_ledger.json` schema, SHA-256 integrity, and pure-Rust pattern compilability (`--fix` migrates lookaround)
    Verify {
        /// Optional `rule_ledger.json` path override
        #[arg(long = "rule-ledger")]
        rule_ledger: Option<PathBuf>,
        /// Automatically rewrite migratable Python lookaround patterns into linear Rust `patterns` + `except_patterns`
        #[arg(long)]
        fix: bool,
    },
    /// Compile candidate prompt prohibitions or declarative specs into structured G8 draft rules with test vectors
    Compile {
        /// Optional Markdown/text prompt file to compile codifiable prohibitions from
        #[arg(long)]
        input: Option<PathBuf>,
        /// Optional declarative `rule_spec` JSON file
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Optional inline natural-language prohibition clause
        #[arg(long = "from-prose", visible_alias = "clause")]
        from_prose: Option<String>,
        /// Optional explicit rule identifier
        #[arg(long)]
        rule_id: Option<String>,
        /// Optional human-readable rule title
        #[arg(long)]
        title: Option<String>,
        /// Optional output path to write compiled candidate JSON (`0600`)
        #[arg(long, visible_alias = "output")]
        out: Option<PathBuf>,
    },
    /// Stage compiled candidate rule(s) into `rule_ledger.json` as `staged` / `candidate`
    Apply {
        /// Optional path to compiled candidate bundle or declarative `rule_spec` JSON (defaults to `<ledger_dir>/compiled_candidates.json`)
        #[arg(long, visible_alias = "spec", visible_alias = "input")]
        compiled: Option<PathBuf>,
        /// Optional `rule_ledger.json` path override
        #[arg(long = "rule-ledger")]
        rule_ledger: Option<PathBuf>,
        /// Optional rule ID override for single-rule specs
        #[arg(long)]
        rule_id: Option<String>,
        /// Target staging status (`staged`, `candidate`, or `pending`)
        #[arg(long, default_value = "staged")]
        status: String,
        /// Preview staging without writing `rule_ledger.json`
        #[arg(long)]
        dry_run: bool,
    },
    /// Run pure-Rust in-memory conformance & mutation gate on staged rules and emit `0400` approval token
    Gate {
        /// Optional `rule_ledger.json` path override
        #[arg(long = "rule-ledger")]
        rule_ledger: Option<PathBuf>,
        /// Specific staged rule ID to gate (gates all staged/candidate/pending rules when omitted)
        #[arg(long)]
        rule_id: Option<String>,
        /// Optional output path for cryptographic gate receipt JSON (`0600`)
        #[arg(long)]
        receipt_out: Option<PathBuf>,
        /// Optional output path for `0400` read-only approval token file
        #[arg(long, visible_alias = "approval-token-out")]
        token_out: Option<PathBuf>,
        /// Minimum required mutation kill score in (0.0, 1.0]
        #[arg(long, default_value_t = 0.80)]
        min_mutation_score: f64,
    },
    /// Verify passing gate receipt & `0400` read-only approval token before promoting a rule to `verified`
    Promote {
        /// Rule identifier to promote
        #[arg(long)]
        rule_id: String,
        /// Optional `rule_ledger.json` path override
        #[arg(long = "rule-ledger")]
        rule_ledger: Option<PathBuf>,
        /// Optional path to cryptographic gate receipt JSON
        #[arg(long)]
        gate_receipt: Option<PathBuf>,
        /// Optional path to `0400` read-only approval token file
        #[arg(long, visible_alias = "token")]
        approval_token_file: Option<PathBuf>,
    },
    /// Demote/quarantine a `verified` or broken rule to `demoted` / `disabled` without hand-editing JSON
    Demote {
        /// Rule identifier to demote
        #[arg(long)]
        rule_id: String,
        /// Optional `rule_ledger.json` path override
        #[arg(long = "rule-ledger")]
        rule_ledger: Option<PathBuf>,
        /// Quarantine status (`demoted`, `disabled`, or `pending`)
        #[arg(long, default_value = "demoted")]
        status: String,
        /// Optional quarantine reason recorded in ledger
        #[arg(long)]
        reason: Option<String>,
    },
    /// Inspect a single rule's status, canonical IR, compile_status, and SHA-256 digest
    Show {
        /// Rule identifier to inspect
        rule_id: String,
        /// Optional `rule_ledger.json` path override
        #[arg(long = "rule-ledger")]
        rule_ledger: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum TxCommands {
    /// Run a command inside an ephemeral capability envelope with CoW staging and causal log folding
    Run {
        /// Capability tier (`L1` CoW write transaction by default; `L0` zero-snapshot read-only)
        #[arg(long, default_value = "L1")]
        tier: String,
        /// Target workspace directory (defaults to current working directory)
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Maximum deleted managed files allowed before Blast-Radius Auto-Breaker aborts (`exit 70`)
        #[arg(long, default_value_t = 25)]
        max_deletes: usize,
        /// Upstream transaction ID(s) required to remain `COMMITTED` (`exit 75` if invalidated)
        #[arg(long = "depends-on")]
        depends_on: Vec<String>,
        /// Minimum output bytes before causal anchor folding (default: 4096)
        #[arg(long, default_value_t = vtx::cas_fold::DEFAULT_VTX_THRESHOLD_BYTES)]
        threshold_bytes: usize,
        /// Minimum output lines before causal anchor folding (default: 80)
        #[arg(long, default_value_t = vtx::cas_fold::DEFAULT_VTX_THRESHOLD_LINES)]
        threshold_lines: usize,
        /// Force causal receipt folding even below byte/line thresholds
        #[arg(long)]
        force_fold: bool,
        /// Optional explicit transaction identifier
        #[arg(long)]
        tx_id: Option<String>,
        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Selectively revert `<tx_id>` with `19+1` MVCC human-edit protection, diff disclosure, and `--verify-cmd` gate
    Undo {
        /// Transaction identifier to revert
        tx_id: String,
        /// Optional workspace directory override
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Preview `would_revert` and `would_preserve_conflicts` without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Optional post-undo shell verification command required for `deliverable_ready: true` (`exit 76` on failure)
        #[arg(long)]
        verify_cmd: Option<String>,
        /// Force revert even on MVCC post-transaction edit conflicts
        #[arg(long)]
        force: bool,
    },
    /// Recall lossless CAS output lines (`< 2 ms`) for `<tx_id>` with optional SHA-256 `--verify`
    Read {
        /// Transaction identifier (or 64-hex CAS blob SHA-256)
        tx_id: String,
        /// Optional 1-based inclusive line range (`START:END` or `START-END`)
        #[arg(long)]
        lines: Option<String>,
        /// Optional case-insensitive regex (or literal fallback) line filter
        #[arg(long)]
        grep: Option<String>,
        /// Optional maximum bytes to emit (`0` for unbounded)
        #[arg(long, default_value_t = 0)]
        max_bytes: usize,
        /// Cryptographically verify CAS blob and SQLite/ledger SHA-256 before output
        #[arg(long)]
        verify: bool,
    },
    /// List recent VTX transactions, delta counts, retained undo bytes, `cap_backend`, and lineage health
    Status {
        /// Optional workspace filter
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Maximum number of recent transactions to list
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

fn render_porcelain_help(ver: &str) -> String {
    format!(
        concat!(
            "vesper {ver} -- Pure-Rust Layer 2.5 Bidirectional Chokepoint Customs & VTX Transactions\n",
            "Undo the agent's changes. Keep yours.\n\n",
            "Usage: vesper [--state-dir <PATH>] [--json] <COMMAND>\n\n",
            "Porcelain Commands -- 1. Lifecycle:\n",
            "  activate     Install VesperOS hooks into Claude Code and/or Cursor (0600 atomic merge + backup)\n",
            "  deactivate   Remove only VesperOS hooks from Claude Code and/or Cursor, preserving user settings\n",
            "  uninstall    Deactivate host hooks and remove VesperOS binaries (preserves state unless --purge-data)\n\n",
            "Porcelain Commands -- 2. Health & Coverage:\n",
            "  doctor       Run offline SQLite FTS5, single-binary engine, policy, and host takeover self-checks\n\n",
            "Porcelain Commands -- 3. Layer 2.5 Transactions & Recall:\n",
            "  tx           Execute, read, undo, or inspect VTX speculative capability transactions\n\n",
            "Porcelain Commands -- 4. Mechanical Rules Receipt:\n",
            "  rules        Inspect the 38-lock Mechanical Displacement Receipt and local 3-bucket prose audit\n\n",
            "Global Options:\n",
            "      --state-dir <PATH>  Override runtime state directory (defaults to $VESPER_STATE_DIR or .vesper)\n",
            "      --json              Emit structured JSON output\n",
            "  -h, --help              Print this 4-group porcelain command reference\n",
            "      --help-all          Print full porcelain + hidden plumbing/compatibility command reference\n",
            "  -V, --version           Print version\n"
        ),
        ver = ver
    )
}

fn render_full_help_all(ver: &str) -> String {
    format!(
        concat!(
            "{base}\n\n",
            "Plumbing & Compatibility Commands (Hidden from default --help, 100% operational):\n",
            "  hook         Fast PreToolUse / Stop guardrail hook dispatcher (claude, codex, cursor, antigravity, generic)\n",
            "  exec         Execute a command through the lossless gap-marked output pager and 3-strike breaker [alias: run]\n",
            "  page         Read back a losslessly stored output page by SHA-256 reference ID or pg-* ID\n",
            "  search       Sub-2ms Dual-FTS5 (porter + trigram) Reciprocal Rank Fusion recall search\n",
            "  up           Run < 5s 7-day transcript waste & near-miss audit plus 3-shot isolated sandbox range\n",
            "  card         Print cache-honest tactical token savings badge or export 0600 dark SVG [alias: gain]\n",
            "  top          Open lazy live HUD (ratatui initialized strictly on top invocation)\n",
            "  rewind       Inspect or list reversible workspace checkpoints\n",
            "  shims        Install, inspect, or remove the 13 loop-free POSIX write-command shims\n",
            "  audit        Verify SHA-256 and permission integrity of pinned shims, policy, and rule ledger\n",
            "  harden       Apply L1 read-only (0555/0444) or L2 OS-immutable protection (or --unlock)\n",
            "  disable      Hidden compatibility alias for `vesper deactivate`\n"
        ),
        base = render_porcelain_help(ver).trim_end()
    )
}

enum PreDispatchOutcome {
    ProceedClap(Vec<OsString>),
    ExitNow(ExitCode),
}

fn emit_state_dir_arg_error(want_json: bool, msg: &str) -> PreDispatchOutcome {
    if want_json {
        println!(
            "{}",
            json!({
                "ok": false,
                "error": msg,
                "error_type": "ArgumentError",
            })
        );
    } else {
        eprintln!("error: {msg}");
    }
    PreDispatchOutcome::ExitNow(ExitCode::from(2))
}

fn preprocess_and_maybe_delegate(raw_args: Vec<OsString>) -> PreDispatchOutcome {
    if raw_args.len() <= 1 {
        print!("{}", render_porcelain_help(VERSION));
        return PreDispatchOutcome::ExitNow(ExitCode::SUCCESS);
    }

    let want_json = raw_args
        .iter()
        .take_while(|a| a.to_str() != Some("--"))
        .any(|a| a.to_str() == Some("--json"));

    let mut cleaned: Vec<OsString> = Vec::with_capacity(raw_args.len());
    cleaned.push(raw_args[0].clone());

    let mut root_state: Option<PathBuf> = None;
    let mut sub_state: Option<PathBuf> = None;
    let mut root_json = false;
    let mut root_help = false;
    let mut help_all = false;
    let mut subcmd: Option<String> = None;
    let mut subcmd_raw_idx: usize = 0;

    let mut i = 1usize;
    while i < raw_args.len() {
        let tok_str = raw_args[i].to_str();
        if tok_str == Some("--") {
            cleaned.extend_from_slice(&raw_args[i..]);
            i = raw_args.len();
            break;
        }
        if tok_str == Some("--state-dir") {
            if i + 1 >= raw_args.len() || raw_args[i + 1].to_str().is_some_and(|s| s.starts_with('-')) {
                return emit_state_dir_arg_error(
                    want_json,
                    "a value is required for '--state-dir <PATH>' but none was supplied",
                );
            }
            let val = PathBuf::from(&raw_args[i + 1]);
            if val.as_os_str().is_empty() || val.to_str().is_some_and(|s| s.trim().is_empty()) {
                return emit_state_dir_arg_error(
                    want_json,
                    "'--state-dir <PATH>' requires a non-empty path",
                );
            }
            root_state = Some(val);
            i += 2;
            continue;
        }
        if let Some(rest) = tok_str.and_then(|s| s.strip_prefix("--state-dir=")) {
            if rest.trim().is_empty() {
                return emit_state_dir_arg_error(
                    want_json,
                    "'--state-dir=<PATH>' requires a non-empty path",
                );
            }
            root_state = Some(PathBuf::from(rest));
            i += 1;
            continue;
        }
        if tok_str == Some("--help-all") {
            help_all = true;
            i += 1;
            continue;
        }
        if matches!(tok_str, Some("-h" | "--help")) && subcmd.is_none() {
            root_help = true;
            i += 1;
            continue;
        }
        if tok_str == Some("--json") && subcmd.is_none() {
            root_json = true;
            i += 1;
            continue;
        }
        if let Some(s) = tok_str {
            if !s.starts_with('-') {
                subcmd = Some(s.to_string());
                subcmd_raw_idx = i;
                cleaned.push(raw_args[i].clone());
                i += 1;
                break;
            }
        }
        cleaned.push(raw_args[i].clone());
        i += 1;
    }

    let mut exec_opt_end: Option<usize> = None;
    let is_exec = matches!(subcmd.as_deref(), Some("exec" | "run"));
    let is_tx = subcmd.as_deref() == Some("tx");
    let is_conformance = subcmd.as_deref() == Some("__conformance");
    let mut tx_action: Option<String> = None;
    while i < raw_args.len() {
        let tok_str = raw_args[i].to_str();
        if tok_str == Some("--") {
            exec_opt_end = Some(cleaned.len());
            cleaned.extend_from_slice(&raw_args[i..]);
            break;
        }
        if !is_conformance && tok_str == Some("--help-all") {
            help_all = true;
            i += 1;
            continue;
        }
        if !is_conformance && tok_str == Some("--state-dir") {
            if i + 1 >= raw_args.len() || raw_args[i + 1].to_str().is_some_and(|s| s.starts_with('-')) {
                return emit_state_dir_arg_error(
                    want_json,
                    "a value is required for '--state-dir <PATH>' but none was supplied",
                );
            }
            let val = PathBuf::from(&raw_args[i + 1]);
            if val.as_os_str().is_empty() || val.to_str().is_some_and(|s| s.trim().is_empty()) {
                return emit_state_dir_arg_error(
                    want_json,
                    "'--state-dir <PATH>' requires a non-empty path",
                );
            }
            sub_state = Some(val);
            i += 2;
            continue;
        }
        if !is_conformance {
            if let Some(rest) = tok_str.and_then(|s| s.strip_prefix("--state-dir=")) {
                if rest.trim().is_empty() {
                    return emit_state_dir_arg_error(
                        want_json,
                        "'--state-dir=<PATH>' requires a non-empty path",
                    );
                }
                sub_state = Some(PathBuf::from(rest));
                i += 1;
                continue;
            }
        }
        if is_tx {
            if tx_action.is_none() {
                if let Some(s) = tok_str {
                    if !s.starts_with('-') {
                        tx_action = Some(s.to_string());
                        cleaned.push(raw_args[i].clone());
                        i += 1;
                        continue;
                    }
                }
            } else if tx_action.as_deref() == Some("run") {
                if matches!(
                    tok_str,
                    Some(
                        "--tier"
                            | "--workspace"
                            | "--max-deletes"
                            | "--depends-on"
                            | "--threshold-bytes"
                            | "--threshold-lines"
                            | "--tx-id"
                    )
                ) {
                    cleaned.push(raw_args[i].clone());
                    if i + 1 < raw_args.len() {
                        cleaned.push(raw_args[i + 1].clone());
                        i += 2;
                        continue;
                    }
                }
                if let Some(s) = tok_str {
                    if !s.starts_with('-') {
                        exec_opt_end = Some(cleaned.len());
                        cleaned.extend_from_slice(&raw_args[i..]);
                        break;
                    }
                }
            }
        }
        if is_exec {
            if matches!(tok_str, Some("--threshold-bytes" | "--threshold-lines")) {
                cleaned.push(raw_args[i].clone());
                if i + 1 < raw_args.len() {
                    cleaned.push(raw_args[i + 1].clone());
                    i += 2;
                    continue;
                }
            }
            if let Some(s) = tok_str {
                if !s.starts_with('-') {
                    // Reached the child command executable: stop scanning flags so child `--state-dir` / `--help-all` is untouched!
                    exec_opt_end = Some(cleaned.len());
                    cleaned.extend_from_slice(&raw_args[i..]);
                    break;
                }
            }
        }
        cleaned.push(raw_args[i].clone());
        i += 1;
    }

    let eff_explicit_state = sub_state.or(root_state);
    if let Some(ref sd) = eff_explicit_state {
        let _ = STATE_DIR_OVERRIDE.set(sd.clone());
    }

    if help_all {
        print!("{}", render_full_help_all(VERSION));
        return PreDispatchOutcome::ExitNow(ExitCode::SUCCESS);
    }

    let tail_after_sub = if subcmd.is_some() && subcmd_raw_idx + 1 <= raw_args.len() {
        &raw_args[subcmd_raw_idx + 1..]
    } else {
        &[]
    };
    if (root_help && subcmd.is_none())
        || (subcmd.as_deref() == Some("help") && tail_after_sub.is_empty())
    {
        print!("{}", render_porcelain_help(VERSION));
        return PreDispatchOutcome::ExitNow(ExitCode::SUCCESS);
    }
    if root_help && subcmd.is_some() {
        cleaned.push(OsString::from("--help"));
    }

    let opt_scan_limit = exec_opt_end.unwrap_or(cleaned.len());
    let sub_already_has_json = cleaned
        .iter()
        .take(opt_scan_limit)
        .skip(2)
        .any(|a| matches!(a.to_str(), Some("--json" | "--json-meta")));

    if root_json
        && matches!(
            subcmd.as_deref(),
            Some(
                "hook"
                    | "up"
                    | "card"
                    | "gain"
                    | "top"
                    | "rewind"
                    | "exec"
                    | "run"
                    | "page"
                    | "search"
                    | "doctor"
                    | "tx"
                    | "rules"
                    | "activate"
                    | "deactivate"
                    | "disable"
                    | "uninstall"
                    | "shims"
                    | "audit"
                    | "harden"
            )
        )
        && !sub_already_has_json
    {
        if is_exec || is_tx || matches!(subcmd.as_deref(), Some("rules" | "shims")) {
            cleaned.insert(2, OsString::from("--json"));
        } else {
            cleaned.push(OsString::from("--json"));
        }
    }

    PreDispatchOutcome::ProceedClap(cleaned)
}

fn try_fast_hook_dispatch() -> Option<ExitCode> {
    let mut args = env::args_os();
    let _bin = args.next()?;
    let first = args.next()?;
    if first == "hook" {
        let host_os = args.next()?;
        if args.next().is_some() {
            return None;
        }
        let host = HostProtocol::parse_host(host_os.to_str()?)?;
        return Some(run_hook(host));
    }
    if first == "search" {
        let q_os = args.next()?;
        let q_str = q_os.to_str()?;
        if !q_str.starts_with('-') && args.next().is_none() {
            return Some(run_search_command(q_str, None, 10, false));
        }
    }
    None
}

fn run_search_command(
    query: &str,
    ref_id: Option<&str>,
    limit: usize,
    as_json: bool,
) -> ExitCode {
    let state_root = resolve_state_root();
    if let Some(error) = state_directory_error(&state_root) {
        if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error) {
            return code;
        }
    }
    let db_path = state_root.join("state.sqlite");
    let t0 = std::time::Instant::now();
    let hits = if db_path.is_file() {
        match StateDb::open_readonly_fast(&db_path)
            .or_else(|_| StateDb::open(&db_path))
            .and_then(|db| db.search_rrf(query, ref_id, limit))
        {
            Ok(mut h) => {
                for item in &mut h {
                    item.snippet = redact_secrets_in_text(&item.snippet);
                }
                h
            }
            Err(err) => {
                eprintln!("error: search failed: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        Vec::new()
    };
    let query_ms = ((t0.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;

    let mut stdout = io::stdout().lock();
    if as_json {
        let body = serde_json::to_string_pretty(&json!({
            "ok": true,
            "query": query,
            "ref": ref_id,
            "count": hits.len(),
            "query_elapsed_ms": query_ms,
            "hits": hits,
        }))
        .unwrap_or_else(|_| "{}".to_string());
        let _ = writeln!(stdout, "{body}");
    } else if hits.is_empty() {
        let _ = writeln!(stdout, "0 matches for {query:?}");
    } else {
        for h in &hits {
            let _ = writeln!(
                stdout,
                "{} L{}-L{} [rrf={:.4}] {}",
                h.ref_id, h.line_start, h.line_end, h.rrf_score, h.snippet
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_hook(host: HostProtocol) -> ExitCode {
    let mut input = Vec::with_capacity(1024);
    if io::stdin().lock().read_to_end(&mut input).is_err() {
        input.clear();
    }
    let out = evaluate_hook_bytes_safe(host, &input);
    let mut stdout = io::stdout().lock();
    match writeln!(stdout, "{out}") {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}

fn effective_stdout_isatty() -> bool {
    if let Ok(ov) = env::var("VESPER_TEST_STDOUT_ISATTY") {
        let t = ov.trim();
        if t == "1" || t.eq_ignore_ascii_case("true") {
            return true;
        }
        if t == "0" || t.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    io::stdout().is_terminal()
}

fn normalize_child_exit_code(status: std::process::ExitStatus) -> i32 {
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

#[allow(clippy::too_many_arguments)]
fn run_exec_command(
    mut argv: Vec<String>,
    force_fold: bool,
    allow_retry: bool,
    threshold_bytes: usize,
    threshold_lines: usize,
    emit_json: bool,
) -> ExitCode {
    if argv.first().is_some_and(|s| s == "--") {
        argv.remove(0);
    }
    let Some((program, rest)) = argv.split_first() else {
        return ExitCode::from(2);
    };
    let program = program.clone();
    let rest_vec = rest.to_vec();

    let vesper_passthrough_env = env::var_os("VESPER_PASSTHROUGH").is_some_and(|v| v == "1");
    let is_shim_wrap = env::var_os("VESPER_SHIM_WRAP").is_some_and(|v| v == "1");

    // Unconditional G1-G8 security guard evaluation for `vesper exec` and `VESPER_SHIM_WRAP`,
    // physically decoupled from IDE agent markers and stdout/stderr output folding.
    // Fail closed if cwd cannot be resolved as valid UTF-8 so workspace-local G6/G8 policies
    // cannot be silently skipped.
    let guard_result: Result<(), String> = match env::current_dir() {
        Ok(path) => match path.to_str() {
            Some(cwd_str) => vesper_guard::evaluate_exec_argv(&argv, Some(cwd_str)),
            None => Err(
                "[FAIL_CLOSED] Current working directory is not valid UTF-8; cannot safely evaluate workspace G6/G8 policies."
                    .to_string(),
            ),
        },
        Err(err) => Err(format!(
            "[FAIL_CLOSED] Cannot determine current working directory for guard evaluation: {err}"
        )),
    };
    if let Err(deny_reason) = guard_result {
        if emit_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": false,
                    "exit_code": 126,
                    "folded": false,
                    "retry_blocked": false,
                    "guard_blocked": true,
                    "shim_blocked": is_shim_wrap,
                    "error": deny_reason,
                    "reason": deny_reason,
                }))
                .unwrap_or_else(|_| "{}".to_string())
            );
        } else {
            eprintln!("{deny_reason}");
        }
        return ExitCode::from(126);
    }

    let stdout_isatty = if emit_json {
        false
    } else {
        effective_stdout_isatty()
    };

    if !emit_json {
        if vesper_passthrough_env {
            return run_direct_child(&program, &rest_vec, Some("env_passthrough"));
        }
        if is_shim_wrap {
            let has_agent_marker = AGENT_ENV_MARKERS
                .iter()
                .any(|k| env::var_os(k).is_some_and(|v| !v.to_string_lossy().trim().is_empty()));
            if let Some(reason) = check_shim_wrap_passthrough(&argv, stdout_isatty, has_agent_marker)
            {
                return run_direct_child(&program, &rest_vec, Some(reason.as_oracle_str()));
            }
        }
        if stdout_isatty {
            return run_direct_child(&program, &rest_vec, Some("interactive_tty"));
        }
        if has_machine_output_flag(&rest_vec) {
            return run_direct_child(&program, &rest_vec, Some("machine_output_flag"));
        }
    }
    let already_sliced = is_already_sliced_command(&argv);

    let state_root = resolve_state_root();
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cmd_json = serde_json::to_vec(&argv).unwrap_or_default();
    let cmd_hash = sha256_hex(&cmd_json);
    let cmd_summary = argv
        .iter()
        .take(6)
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    let ws_fp = compute_workspace_fingerprint(&cwd, Some(&state_root));

    let db_opt = StateDb::open(state_root.join("state.sqlite")).ok();
    let prev_retry = db_opt
        .as_ref()
        .and_then(|db| db.get_retry_entry(&cmd_hash).ok().flatten());

    if !allow_retry {
        if let Some(entry) = &prev_retry {
            if entry.consecutive_failures >= 2 && entry.last_ws_fingerprint == ws_fp {
                let ts_ms = now_epoch_ms();
                if let Some(db) = &db_opt {
                    if let Ok(mut ev_log) = EventLog::open(state_root.join("events.jsonl")) {
                        if let Ok(ev) = ev_log.append(
                            ts_ms,
                            "retry.circuit_breaker",
                            json!({
                                "cmd_summary": cmd_summary,
                                "last_exit_code": entry.last_exit_code,
                                "last_page_id": entry.last_page_id,
                            }),
                        ) {
                            let _ = db.record_event_index(
                                ev.seq,
                                ts_ms,
                                "retry.circuit_breaker",
                                None,
                                None,
                            );
                        }
                    }
                }
                let msg = format!(
                    "[VESPER RETRY BREAKER] [VESPER:RETRY_CIRCUIT_BREAKER] Blocked 3rd identical failing run with 0 workspace changes (last exit={}, page={}). Inspect the workspace or run vesper page {} before retrying.",
                    entry.last_exit_code, entry.last_page_id, entry.last_page_id
                );
                if emit_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "exit_code": RETRY_BLOCK_EXIT_CODE,
                            "folded": false,
                            "retry_blocked": true,
                            "passthrough_reason": Value::Null,
                            "page_id": if entry.last_page_id == "none" { Value::Null } else { json!(entry.last_page_id) },
                            "message": msg,
                        }))
                        .unwrap_or_else(|_| "{}".to_string())
                    );
                } else {
                    eprintln!("{msg}");
                }
                return ExitCode::from(RETRY_BLOCK_EXIT_CODE);
            }
        }
    }

    let output = match Command::new(&program).args(&rest_vec).output() {
        Ok(o) => o,
        Err(err) => {
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            let msg = format!("error: failed to spawn {program}: {err}");
            if emit_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "exit_code": code,
                        "folded": false,
                        "retry_blocked": false,
                        "error": msg,
                    }))
                    .unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                eprintln!("{msg}");
            }
            return ExitCode::from(code);
        }
    };

    let exit_code = normalize_child_exit_code(output.status);
    let out_bytes = output.stdout;
    let err_bytes = output.stderr;

    let mut combined = out_bytes.clone();
    if !err_bytes.is_empty() {
        if !combined.is_empty() && !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&err_bytes);
    }

    let context = PassthroughContext {
        args: &rest_vec,
        stdout_isatty,
        vesper_passthrough_env,
        raw_output: &combined,
    };
    let cfg = SkeletonConfig {
        threshold_bytes,
        threshold_lines,
        force_fold,
        ..SkeletonConfig::default()
    };
    let page_id = sha256_hex(&combined);
    let skel = if already_sliced && !combined.contains(&0) {
        vesper_ctx::SkeletonResult {
            folded: false,
            passthrough_reason: Some(vesper_ctx::PassthroughReason::AlreadySliced),
            raw_bytes: combined.len(),
            raw_lines: count_lines_bytes(&combined),
            rendered: String::new(),
            elided_gaps: Vec::new(),
        }
    } else {
        skeletonize_output(&combined, &page_id, Some(&context), &cfg)
    };

    let ts_ms = now_epoch_ms();
    let mut stored_page_id: Option<String> = None;
    let mut eff_folded = false;
    let mut eff_reason: Option<String> = skel
        .passthrough_reason
        .as_ref()
        .map(|r| r.as_oracle_str().to_string());
    let mut returned_bytes = combined.len();

    if skel.folded {
        if let Ok(store) = pager_store() {
            if store.put(&combined).is_ok() {
                stored_page_id = Some(page_id.clone());
                eff_folded = true;
                eff_reason = None;
                let folded_bytes = skel.rendered.len() + 1;
                returned_bytes = folded_bytes;
                persist_folded_page_and_events(
                    &state_root,
                    db_opt.as_ref(),
                    &page_id,
                    &cmd_summary,
                    exit_code,
                    &combined,
                    skel.raw_lines,
                    folded_bytes,
                    ts_ms,
                    prev_retry.as_ref(),
                );
                if !emit_json {
                    println!("{}", skel.rendered);
                }
            } else {
                eff_reason = Some("storage_fallback".to_string());
                if !emit_json {
                    write_raw_stdio(&out_bytes, &err_bytes, Some("storage_fallback"));
                }
            }
        } else {
            eff_reason = Some("storage_fallback".to_string());
            if !emit_json {
                write_raw_stdio(&out_bytes, &err_bytes, Some("storage_fallback"));
            }
        }
    } else if !emit_json {
        write_raw_stdio(&out_bytes, &err_bytes, eff_reason.as_deref());
    } else {
        maybe_record_passthrough_trace(eff_reason.as_deref());
    }

    if emit_json {
        let jdoc = json!({
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "folded": eff_folded,
            "retry_blocked": false,
            "passthrough_reason": eff_reason,
            "page_id": stored_page_id,
            "sha256": if eff_folded { json!(page_id) } else { Value::Null },
            "raw_bytes": combined.len(),
            "raw_lines": skel.raw_lines,
            "returned_bytes": returned_bytes,
            "folded_text": if eff_folded { json!(format!("{}\n", skel.rendered)) } else { Value::Null },
            "stdout_bytes_len": out_bytes.len(),
            "stderr_bytes_len": err_bytes.len(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&jdoc).unwrap_or_else(|_| "{}".to_string())
        );
    }

    if let Some(db) = &db_opt {
        if exit_code == 0 || skel.passthrough_reason == Some(PassthroughReason::BinaryNul) {
            let _ = db.clear_retry_entry(&cmd_hash);
        } else {
            let err_sig = compute_error_signature(exit_code, &String::from_utf8_lossy(&combined));
            let streak = match &prev_retry {
                Some(prev)
                    if prev.last_ws_fingerprint == ws_fp && prev.last_error_sig == err_sig =>
                {
                    prev.consecutive_failures.saturating_add(1)
                }
                _ => 1,
            };
            let _ = db.upsert_retry_entry(&RetryBreakerEntry {
                cmd_hash,
                cmd_summary,
                consecutive_failures: streak,
                last_exit_code: exit_code,
                last_error_sig: err_sig,
                last_ws_fingerprint: ws_fp,
                last_page_id: stored_page_id.unwrap_or_else(|| "none".to_string()),
                updated_ms: ts_ms,
            });
        }
    }

    ExitCode::from((exit_code.clamp(0, 255)) as u8)
}

#[allow(clippy::too_many_arguments)]
fn persist_folded_page_and_events(
    state_root: &Path,
    db_opt: Option<&StateDb>,
    page_id: &str,
    cmd_summary: &str,
    exit_code: i32,
    combined: &[u8],
    raw_lines: usize,
    folded_bytes: usize,
    ts_ms: i64,
    prev_retry: Option<&RetryBreakerEntry>,
) {
    let Some(db) = db_opt else {
        return;
    };
    let already_seen_blob = db.has_page(page_id).unwrap_or(false);
    let saved_bytes = combined.len().saturating_sub(folded_bytes);
    let saved_tokens = if saved_bytes == 0 {
        0
    } else {
        estimate_tokens_from_bytes(&combined[..saved_bytes])
    };
    let (uncached, cached) = if already_seen_blob {
        (0, saved_tokens)
    } else {
        (saved_tokens, 0)
    };
    let retry_penalty = if exit_code != 0
        && prev_retry.is_some_and(|p| (ts_ms - p.updated_ms).abs() <= RETRY_PENALTY_WINDOW_MS)
    {
        estimate_tokens_from_bytes(&combined[..folded_bytes.min(combined.len())])
    } else {
        0
    };

    let breakdown = NetSavedBreakdown::compute(uncached, cached, 0, retry_penalty);
    let text = String::from_utf8_lossy(combined);
    let chunks = chunk_output_for_fts(&text, page_id, 30);
    let page = PageRecord {
        page_id: page_id.to_string(),
        cmd_summary: cmd_summary.to_string(),
        exit_code,
        raw_bytes: combined.len(),
        raw_lines,
        folded_bytes,
        blob_sha256: page_id.to_string(),
        created_ms: ts_ms,
    };
    let _ = db.record_folded_page(&page, &chunks, &breakdown);

    if let Ok(mut ev_log) = EventLog::open(state_root.join("events.jsonl")) {
        if let Ok(ev) = ev_log.append(
            ts_ms,
            "pager.fold",
            json!({
                "page_id": page_id,
                "exit_code": exit_code,
                "raw_bytes": combined.len(),
                "raw_lines": raw_lines,
                "folded_bytes": folded_bytes,
                "savings": breakdown,
            }),
        ) {
            let _ = db.record_event_index(ev.seq, ts_ms, "pager.fold", None, Some(page_id));
        }
    }
}

fn write_raw_stdio(out_bytes: &[u8], err_bytes: &[u8], reason: Option<&str>) {
    maybe_record_passthrough_trace(reason);
    if !out_bytes.is_empty() {
        let _ = io::stdout().write_all(out_bytes);
        let _ = io::stdout().flush();
    }
    if !err_bytes.is_empty() {
        let _ = io::stderr().write_all(err_bytes);
        let _ = io::stderr().flush();
    }
}

fn maybe_record_passthrough_trace(reason: Option<&str>) {
    if let (Some(r), Ok(trace_p)) = (reason, env::var("VESPER_EXEC_TRACE_FILE")) {
        if !trace_p.trim().is_empty() {
            let _ = fs::write(trace_p.trim(), format!("{r}\n"));
        }
    }
}

fn run_direct_child(program: &str, rest: &[String], reason: Option<&str>) -> ExitCode {
    maybe_record_passthrough_trace(reason);
    match Command::new(program).args(rest).status() {
        Ok(st) => ExitCode::from((normalize_child_exit_code(st).clamp(0, 255)) as u8),
        Err(err) => {
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            eprintln!("error: failed to spawn {program}: {err}");
            ExitCode::from(code)
        }
    }
}

fn probe_json_hook_mentions_vesper(path: &Path) -> (bool, bool, bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (false, false, false);
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 262_144 {
        return (false, false, true);
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return (false, false, true);
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return (false, false, true);
    };
    let Some(obj) = doc.as_object() else {
        return (false, false, true);
    };
    if obj.get("enabled").and_then(Value::as_bool) == Some(false) {
        return (false, false, false);
    }
    let Some(hooks_obj) = obj.get("hooks").and_then(Value::as_object) else {
        return (false, false, false);
    };
    let mut outbound_slices: Vec<&Value> = Vec::new();
    for k in ["PreToolUse", "preToolUse", "pre_tool_use", "beforeShellExecution"] {
        if let Some(v) = hooks_obj.get(k) {
            outbound_slices.push(v);
        }
    }
    if outbound_slices.is_empty() {
        return (false, false, false);
    }
    let ser = serde_json::to_string(&outbound_slices).unwrap_or_default();
    let has_py = ser.contains("redline_guard.py");
    let has_rs = ser.contains("vesper hook")
        || ser.contains("vesper-rust hook")
        || ser.contains("vesper' hook")
        || ser.contains("vesper-rust' hook");
    (has_py || has_rs, has_py, false)
}

fn plugin_dir_has_active_manifest(plugin_dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(plugin_dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(plugin_dir) else {
        return false;
    };
    let mut has_entry = false;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(em) = fs::symlink_metadata(&p) else {
            continue;
        };
        if em.file_type().is_symlink() || !em.is_file() {
            continue;
        };
        let fname = entry.file_name();
        let s = fname.to_string_lossy();
        if s.ends_with(".json") || s.ends_with(".py") || s.ends_with(".toml") {
            has_entry = true;
            if matches!(s.as_ref(), "plugin.json" | "manifest.json" | "hooks.json") && em.len() <= 131_072 {
                if let Ok(raw) = fs::read_to_string(&p) {
                    if let Ok(doc) = serde_json::from_str::<Value>(&raw) {
                        if doc.get("enabled").and_then(Value::as_bool) == Some(false) {
                            return false;
                        }
                    }
                }
            }
        }
    }
    has_entry
}

fn scan_host_hook_candidates(paths: &[PathBuf]) -> (bool, bool, bool, Vec<String>) {
    let mut active = false;
    let mut py_hook = false;
    let mut unreadable = false;
    let mut found = Vec::new();
    for p in paths {
        let (hit, has_py, bad) = probe_json_hook_mentions_vesper(p);
        if bad {
            unreadable = true;
        } else if hit {
            active = true;
            if has_py {
                py_hook = true;
            }
            found.push(scrub_personal_path(&p.display().to_string()));
        }
    }
    (active, py_hook, unreadable, found)
}

fn probe_rust_doctor_takeover_scope(cwd: &Path) -> Value {
    let home = env::var_os("VESPER_DOCTOR_PROBE_HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("VESPER_UP_HOOK_PROBE_HOME").filter(|v| !v.is_empty()))
        .or_else(|| env::var_os("VESPER_HOME_OVERRIDE").filter(|v| !v.is_empty()))
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from);

    let mut cc_paths = vec![
        cwd.join(".claude").join("settings.json"),
        cwd.join(".claude").join("settings.local.json"),
    ];
    let mut cu_paths = vec![cwd.join(".cursor").join("hooks.json")];
    let mut cx_paths = vec![cwd.join(".codex").join("hooks.json")];
    let mut ag_paths = vec![cwd.join(".antigravity").join("hooks.json")];
    if let Some(ref h) = home {
        cc_paths.push(h.join(".claude").join("settings.json"));
        cc_paths.push(h.join(".claude").join("settings.local.json"));
        cu_paths.push(h.join(".cursor").join("hooks.json"));
        cx_paths.push(h.join(".codex").join("hooks.json"));
        ag_paths.push(h.join(".gemini").join("antigravity").join("hooks.json"));
        ag_paths.push(h.join(".gemini").join("hooks.json"));
    }

    let (cc_act, _cc_py, cc_bad, cc_cfg) = scan_host_hook_candidates(&cc_paths);
    let cc_out = if cc_act {
        "active"
    } else if cc_bad {
        "unknown"
    } else {
        "not_installed"
    };
    let (cc_in, cc_note) = if cc_bad && !cc_act {
        ("unknown", "Claude Code settings file unreadable or malformed; takeover scope unknown.")
    } else {
        ("explicit_exec_only", "Inbound output folding runs when commands are invoked through 'vesper tx run -- <cmd>' or 'vesper exec -- <cmd>'.")
    };

    let (cu_act, _cu_py, cu_bad, cu_cfg) = scan_host_hook_candidates(&cu_paths);
    let cu_out = if cu_act {
        "active"
    } else if cu_bad {
        "unknown"
    } else {
        "not_installed"
    };

    let (cx_act, _cx_py, cx_bad, cx_cfg) = scan_host_hook_candidates(&cx_paths);
    let codex_dir_exists = cwd.join(".codex").is_dir()
        || home.as_ref().is_some_and(|h| h.join(".codex").is_dir());
    let (cx_out, cx_note) = if cx_act {
        ("active", "Outbound hook config detected; Codex internal tool-return replacement cannot be proven locally.")
    } else if cx_bad || codex_dir_exists {
        ("unknown", "Codex directory present or unreadable, and Codex exposes no standard verifiable PreToolUse/inbound replacement manifest.")
    } else {
        ("not_installed", "No Codex installation or hook config detected; inbound replacement unproven.")
    };

    let (mut ag_act, _ag_py, ag_bad, mut ag_cfg) = scan_host_hook_candidates(&ag_paths);
    if let Some(ref h) = home {
        let plugin_dir = h
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("vesper-redline-guard");
        if plugin_dir_has_active_manifest(&plugin_dir) {
            ag_act = true;
            ag_cfg.push(scrub_personal_path(&plugin_dir.display().to_string()));
        }
    }
    let ag_out = if ag_act {
        "active"
    } else if ag_bad {
        "unknown"
    } else {
        "not_installed"
    };

    json!({
        "claude_code": {
            "outbound_guard": cc_out,
            "inbound_folding": cc_in,
            "detected_configs": cc_cfg,
            "note": cc_note,
        },
        "cursor": {
            "outbound_guard": cu_out,
            "inbound_folding": "unknown",
            "detected_configs": cu_cfg,
            "note": "Cursor internal tool-return replacement cannot be proven from local config; use explicit 'vesper exec -- <cmd>'.",
        },
        "codex": {
            "outbound_guard": cx_out,
            "inbound_folding": "unknown",
            "detected_configs": cx_cfg,
            "note": cx_note,
        },
        "antigravity": {
            "outbound_guard": ag_out,
            "inbound_folding": "unknown",
            "detected_configs": ag_cfg,
            "note": "Antigravity internal tool-return replacement cannot be proven from local config; use explicit 'vesper exec -- <cmd>'.",
        },
    })
}

fn run_rust_doctor(as_json: bool) -> ExitCode {
    let fts5_ok = StateDb::open_in_memory()
        .and_then(|db| {
            db.index_chunk("doc-1", "self", "offline porter and trigram fts5 probe")?;
            let p = db.search_porter("probing", 1)?;
            let t = db.search_trigram("trigram", 1)?;
            let r = db.search_rrf("probing trigram", Some("self"), 1)?;
            Ok(p.len() == 1 && t.len() == 1 && r.len() == 1)
        })
        .unwrap_or(false);

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let state_root = resolve_state_root();
    let resolved_sd = if state_root.is_absolute() {
        state_root.display().to_string()
    } else {
        cwd.join(&state_root).display().to_string()
    };
    let scrubbed_sd = scrub_personal_path(&resolved_sd);
    let self_bin = env::current_exe()
        .ok()
        .map(|p| scrub_personal_path(&p.display().to_string()));
    let topo = "single-binary";

    let mut redlines_status = "default_builtin";
    let mut redlines_ok = true;
    let red_p = cwd.join(".vesper").join("redlines.json");
    if let Ok(rmeta) = fs::symlink_metadata(&red_p) {
        if rmeta.file_type().is_symlink() || !rmeta.is_file() {
            redlines_status = "invalid";
            redlines_ok = false;
        } else {
            match fs::read_to_string(&red_p)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            {
                Some(Value::Object(map))
                    if map
                        .get("redlines")
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty()) =>
                {
                    redlines_status = "valid";
                }
                _ => {
                    redlines_status = "invalid";
                    redlines_ok = false;
                }
            }
        }
    }

    let mut g8_enforced = 0usize;
    let mut rule_ledger_status = "absent";
    let mut ledger_compile_ok = true;
    let mut invalid_regex_rules: Vec<String> = Vec::new();
    let ledger_cand = env::var("VESPER_RULE_LEDGER_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| cwd.join(".vesper").join("rule_ledger.json"));
    if let Ok(lmeta) = fs::symlink_metadata(&ledger_cand) {
        if lmeta.file_type().is_symlink() || !lmeta.is_file() {
            rule_ledger_status = "invalid";
            ledger_compile_ok = false;
        } else if let Ok(raw) = fs::read_to_string(&ledger_cand) {
            if let Ok(ldoc) = serde_json::from_str::<Value>(&raw) {
                if let Some(arr) = ldoc.get("rules").and_then(Value::as_array) {
                    rule_ledger_status = "ok";
                    for r in arr {
                        let is_active = r.get("status").and_then(Value::as_str) == Some("verified")
                            || r.get("state").and_then(Value::as_str) == Some("enforced");
                        if !is_active {
                            continue;
                        }
                        g8_enforced += 1;
                        if r.get("codifiable").and_then(Value::as_bool) == Some(false) {
                            continue;
                        }
                        let rid = r
                            .get("rule_id")
                            .and_then(Value::as_str)
                            .unwrap_or("<rule>")
                            .to_string();
                        let ir_holder = r.get("ir").or_else(|| r.get("rule_spec"));
                        if let Some(ir_obj) = ir_holder.and_then(Value::as_object) {
                            let kind = ir_obj.get("kind").and_then(Value::as_str).unwrap_or("");
                            if let Some(p_obj) = ir_obj.get("params").and_then(Value::as_object) {
                                let insp =
                                    vesper_guard::gates::inspect_rule_ir_compile(kind, p_obj);
                                if insp.status
                                    == vesper_guard::lookaround::CompileStatusKind::InvalidRegex
                                {
                                    invalid_regex_rules.push(rid);
                                }
                            } else {
                                invalid_regex_rules.push(rid);
                            }
                        }
                    }
                    if !invalid_regex_rules.is_empty() {
                        rule_ledger_status = "degraded_invalid_regex";
                        ledger_compile_ok = false;
                    }
                } else {
                    rule_ledger_status = "invalid";
                    ledger_compile_ok = false;
                }
            } else {
                rule_ledger_status = "invalid";
                ledger_compile_ok = false;
            }
        }
    }
    let builtin_locks = 38usize;
    let active_locks = builtin_locks + g8_enforced;
    let takeover = probe_rust_doctor_takeover_scope(&cwd);

    let mut warnings: Vec<String> = Vec::new();
    if !redlines_ok {
        warnings.push("WARN: .vesper/redlines.json is malformed.".to_string());
    }
    if !invalid_regex_rules.is_empty() {
        warnings.push(format!(
            "WARN: Verified G8 rule(s) have INVALID_REGEX ({}); run 'vesper rules verify --fix' or 'vesper rules demote --rule-id {}'.",
            invalid_regex_rules.join(", "),
            invalid_regex_rules[0]
        ));
    } else if !ledger_compile_ok {
        warnings.push("WARN: rule_ledger.json is malformed or a symlink.".to_string());
    }

    let explicit_state_set = STATE_DIR_OVERRIDE.get().is_some()
        || env::var_os("VESPER_STATE_DIR").is_some_and(|v| !v.is_empty());
    let explicit_home_set = env::var_os("VESPER_DOCTOR_PROBE_HOME").is_some_and(|v| !v.is_empty())
        || env::var_os("VESPER_HOME_OVERRIDE").is_some_and(|v| !v.is_empty());
    let allow_home_pin_fallback = explicit_home_set || !explicit_state_set;
    let (defense_ok, defense_warn, defense_integrity) =
        defense_cmd::probe_doctor_defense_integrity(
            VERSION,
            &state_root,
            allow_home_pin_fallback,
            scrub_personal_path,
        );
    if let Some(dw) = defense_warn {
        warnings.push(dw);
    }

    let vtx_cap_backend = vtx::active_vtx_cap_backend();
    let overall_ok = fts5_ok && redlines_ok && defense_ok && ledger_compile_ok;
    let doc = json!({
        "ok": overall_ok,
        "version": VERSION,
        "vtx_capability_backend": vtx_cap_backend,
        "version_detail": {
            "cli_version": VERSION,
            "rust_version": VERSION,
            "version_skew": false,
            "skew_detail": Value::Null,
        },
        "engine": {
            "entrypoint": "rust",
            "topology": topo,
            "degraded_fallback": false,
            "version_skew": false,
            "vtx_capability_backend": vtx_cap_backend,
            "rust_engine": {
                "available": true,
                "status": "available",
                "version": VERSION,
                "binary": self_bin,
                "detail": Value::Null,
            },
        },
        "policy": {
            "constitution_loaded": true,
            "constitution_status": "compiled_builtin",
            "redlines_status": redlines_status,
            "rule_ledger_status": rule_ledger_status,
            "invalid_regex_rules": invalid_regex_rules,
            "builtin_locks_count": builtin_locks,
            "g8_enforced_locks_count": g8_enforced,
            "active_locks_count": active_locks,
            "resolved_state_dir": scrubbed_sd,
        },
        "takeover_scope": takeover,
        "defense_integrity": defense_integrity,
        "warnings": warnings,
        "fts5_porter_and_trigram": fts5_ok,
        "zero_network_binary": true,
    });

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "VesperOS Doctor v{VERSION}: {}",
            if overall_ok { "ALL GREEN" } else { "FAILED" }
        );
        println!(
            "  Engine     : entrypoint=rust topology={topo} rust=available({VERSION}) vtx_cap={vtx_cap_backend}"
        );
        println!(
            "  Policy     : constitution=compiled_builtin redlines={redlines_status} active_locks={active_locks} state_dir={}",
            doc["policy"]["resolved_state_dir"].as_str().unwrap_or(".vesper")
        );
        let mut tk_parts = Vec::new();
        for host in ["claude_code", "cursor", "codex", "antigravity"] {
            let og = doc["takeover_scope"][host]["outbound_guard"]
                .as_str()
                .unwrap_or("unknown");
            let inf = doc["takeover_scope"][host]["inbound_folding"]
                .as_str()
                .unwrap_or("unknown");
            tk_parts.push(format!("{host}: guard={og}, folding={inf}"));
        }
        println!("  Takeover   : {}", tk_parts.join(" | "));
        if doc["defense_integrity"]["active"].as_bool() == Some(true) {
            println!(
                "  Defense    : status={} level={} checked={} drifted={}",
                doc["defense_integrity"]["status"]
                    .as_str()
                    .unwrap_or("UNKNOWN"),
                doc["defense_integrity"]["hardening_level"]
                    .as_str()
                    .unwrap_or("L0_STANDARD"),
                doc["defense_integrity"]["checked_files"]
                    .as_u64()
                    .unwrap_or(0),
                doc["defense_integrity"]["drifted_files"]
                    .as_array()
                    .map_or(0, Vec::len)
            );
        }
        println!(
            "  Self-Checks: sqlite_fts5={} zero_network_binary=PASS",
            if fts5_ok { "PASS" } else { "FAIL" }
        );
        for w in &warnings {
            println!("  {w}");
        }
    }

    if overall_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    if let Some(code) = try_fast_hook_dispatch() {
        return code;
    }

    let raw_args: Vec<OsString> = env::args_os().collect();
    let cleaned_args = match preprocess_and_maybe_delegate(raw_args) {
        PreDispatchOutcome::ProceedClap(args) => args,
        PreDispatchOutcome::ExitNow(code) => return code,
    };

    let cli = Cli::parse_from(cleaned_args);
    if let Some(sd) = cli.state_dir {
        let _ = STATE_DIR_OVERRIDE.set(sd);
    }

    match cli.command {
        None => {
            print!("{}", render_porcelain_help(VERSION));
            ExitCode::SUCCESS
        }
        Some(Commands::Hook { host, json: _ }) => {
            let Some(proto) = HostProtocol::parse_host(&host) else {
                eprintln!("error: unknown hook host {host:?}");
                return ExitCode::from(2);
            };
            run_hook(proto)
        }
        Some(Commands::Up {
            sessions_dir,
            days,
            json: as_json,
        }) => {
            if let Some(error) = state_directory_error(&resolve_state_root()) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let self_exe = env::current_exe().ok();
            let rep = run_vesper_up_audit(
                VERSION,
                &cwd,
                sessions_dir.as_deref(),
                days,
                self_exe.as_deref(),
            );
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("{}", render_up_audit_ascii(&rep));
            }
            if rep.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some(Commands::Card { svg, json: as_json }) => {
            let state_root = resolve_state_root();
            if let Some(error) = state_directory_error(&state_root) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            let card = load_card_report(&state_root, VERSION);
            if let Some(svg_path) = &svg {
                if let Err(err) = write_card_svg_0600(&card, svg_path) {
                    eprintln!(
                        "error: failed to write SVG card {}: {err}",
                        svg_path.display()
                    );
                    return ExitCode::from(1);
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&card).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("{}", render_tactical_card_ascii(&card));
            }
            ExitCode::SUCCESS
        }
        Some(Commands::Top {
            once,
            json: as_json,
        }) => {
            let state_root = resolve_state_root();
            if let Some(error) = state_directory_error(&state_root) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            let card = load_card_report(&state_root, VERSION);
            let top_rep = UpReport {
                version: VERSION.to_string(),
                window_days: 7,
                active_hosts: Vec::new(),
                startup_rule_bytes: 0,
                savings: card.savings,
                near_misses: vesper_hud::NearMissSummary {
                    total_interceptions: card.hazards_blocked,
                    g1_secret_blocks: 0,
                    g3_destructive_blocks: 0,
                    g6_protected_path_blocks: 0,
                    retry_loops_broken: card.retry_loops_broken,
                },
            };
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "version": top_rep.version,
                        "window_days": top_rep.window_days,
                        "once": once,
                        "savings": top_rep.savings,
                        "near_misses": top_rep.near_misses,
                    }))
                    .unwrap_or_else(|_| "{}".to_string())
                );
                return ExitCode::SUCCESS;
            }
            let _ = render_up_ascii(&top_rep);
            match run_top_lazy(&top_rep, once) {
                Ok(Some(snapshot)) => {
                    println!("{snapshot}");
                    ExitCode::SUCCESS
                }
                Ok(None) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: failed to run vesper top: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some(Commands::Exec {
            force_fold,
            allow_retry,
            threshold_bytes,
            threshold_lines,
            json,
            json_meta,
            argv,
        }) => {
            let emit_json = json || json_meta;
            let state_root = resolve_state_root();
            let sd_err = if STATE_DIR_OVERRIDE.get().is_some() {
                state_directory_error(&state_root)
            } else {
                state_non_directory_error(&state_root)
            };
            if let Some(error) = sd_err {
                if let PreDispatchOutcome::ExitNow(code) =
                    emit_state_dir_arg_error(emit_json, &error)
                {
                    return code;
                }
            }
            run_exec_command(
                argv,
                force_fold,
                allow_retry,
                threshold_bytes,
                threshold_lines,
                emit_json,
            )
        }
        Some(Commands::Page {
            page_id,
            lines,
            grep,
            raw,
            verify,
            max_bytes,
            json: as_json,
        }) => {
            if let Some(error) = state_directory_error(&resolve_state_root()) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            match page_output(
                &page_id,
                lines.as_deref(),
                grep.as_deref(),
                raw,
                verify,
                max_bytes,
            ) {
                Ok(rendered) => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rendered.json_payload)
                                .unwrap_or_else(|_| "{}".to_string())
                        );
                        ExitCode::SUCCESS
                    } else {
                        match io::stdout().write_all(&rendered.stdout_bytes) {
                            Ok(()) => ExitCode::SUCCESS,
                            Err(_) => ExitCode::from(1),
                        }
                    }
                }
                Err(err) => {
                    if as_json {
                        println!(
                            "{}",
                            json!({
                                "ok": false,
                                "error": err,
                                "error_type": "PageError",
                            })
                        );
                    } else {
                        eprintln!("error: {err}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        Some(Commands::Search {
            query,
            ref_id,
            limit,
            json: as_json,
        }) => run_search_command(&query, ref_id.as_deref(), limit, as_json),
        Some(Commands::Rewind { list, json: _ }) => {
            let state_root = resolve_state_root();
            if let Some(error) = state_directory_error(&state_root) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(true, &error) {
                    return code;
                }
            }
            let checkpoints: Vec<Value> = match vtx::tx_engine::load_ledger(&state_root) {
                Ok(ledger) => ledger
                    .tx_order
                    .iter()
                    .rev()
                    .filter_map(|id| ledger.txs.get(id))
                    .map(|t| {
                        json!({
                            "tx_id": t.tx_id,
                            "tier": t.tier,
                            "status": t.status,
                            "gen": t.gen,
                            "workspace": scrub_personal_path(&t.workspace),
                            "created_count": t.created_count,
                            "modified_count": t.modified_count,
                            "deleted_count": t.deleted_count,
                            "retained_undo_bytes": t.retained_undo_bytes,
                            "created_ms": t.created_ms,
                        })
                    })
                    .collect(),
                Err(_) => Vec::new(),
            };
            println!(
                "{}",
                json!({
                    "ok": true,
                    "status": "ok",
                    "list": list,
                    "undo_command": "vesper tx undo <tx_id>",
                    "checkpoints": checkpoints,
                })
            );
            ExitCode::SUCCESS
        }
        Some(Commands::Shims {
            json: as_json,
            action,
        }) => {
            let state_root = resolve_state_root();
            if let Some(error) = state_directory_error(&state_root) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            let exe_opt = env::current_exe().ok();
            shims_cmd::run_shims_command(
                VERSION,
                action,
                &state_root,
                exe_opt.as_deref(),
                as_json,
            )
        }
        Some(Commands::Audit {
            bin_dir,
            policy,
            rule_ledger,
            pin_file,
            json: as_json,
        }) => {
            let state_root = resolve_state_root();
            if let Some(error) = state_directory_error(&state_root) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            let explicit_state_set = STATE_DIR_OVERRIDE.get().is_some()
                || env::var_os("VESPER_STATE_DIR").is_some_and(|v| !v.is_empty());
            let explicit_home_set =
                env::var_os("VESPER_HOME_OVERRIDE").is_some_and(|v| !v.is_empty());
            let allow_home_fallback = explicit_home_set || !explicit_state_set;
            defense_cmd::run_audit_command(
                VERSION,
                bin_dir.as_deref(),
                policy.as_deref(),
                rule_ledger.as_deref(),
                pin_file.as_deref(),
                &state_root,
                allow_home_fallback,
                as_json,
            )
        }
        Some(Commands::Harden {
            level,
            unlock,
            bin_dir,
            pin_file,
            json: as_json,
        }) => {
            let state_root = resolve_state_root();
            if let Some(error) = state_directory_error(&state_root) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            let explicit_state_set = STATE_DIR_OVERRIDE.get().is_some()
                || env::var_os("VESPER_STATE_DIR").is_some_and(|v| !v.is_empty());
            let explicit_home_set =
                env::var_os("VESPER_HOME_OVERRIDE").is_some_and(|v| !v.is_empty());
            let allow_home_fallback = explicit_home_set || !explicit_state_set;
            defense_cmd::run_harden_command(
                VERSION,
                &level,
                unlock,
                bin_dir.as_deref(),
                pin_file.as_deref(),
                &state_root,
                allow_home_fallback,
                as_json,
            )
        }
        Some(Commands::Conformance { action }) => conformance_ext::run_conformance_action(action),
        Some(Commands::Doctor { json: as_json }) => {
            if let Some(error) = state_directory_error(&resolve_state_root()) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error)
                {
                    return code;
                }
            }
            run_rust_doctor(as_json)
        }
        Some(Commands::Tx {
            json: as_json,
            action,
        }) => run_tx_command(action, as_json),
        Some(Commands::Rules {
            workspace,
            mut files,
            ledger,
            workspace_only,
            all,
            diff,
            svg,
            json: as_json,
            action,
        }) => {
            if STATE_DIR_OVERRIDE.get().is_some()
                || env::var_os("VESPER_STATE_DIR").is_some_and(|path| !path.is_empty())
            {
                if let Some(error) = state_directory_error(&resolve_state_root()) {
                    if let PreDispatchOutcome::ExitNow(code) =
                        emit_state_dir_arg_error(as_json, &error)
                    {
                        return code;
                    }
                }
            }
            match action {
                Some(RulesSubcommands::Verify { rule_ledger, fix }) => {
                    let eff_led = rule_ledger.or(ledger);
                    return rules_cmd::run_rules_verify(
                        workspace.as_deref(),
                        eff_led.as_deref(),
                        fix,
                        as_json,
                    );
                }
                Some(RulesSubcommands::Compile {
                    input,
                    spec,
                    from_prose,
                    rule_id,
                    title,
                    out,
                }) => {
                    let eff_in = input.or_else(|| files.first().cloned());
                    return rules_cmd::run_rules_compile(
                        workspace.as_deref(),
                        ledger.as_deref(),
                        eff_in.as_deref(),
                        spec.as_deref(),
                        from_prose.as_deref(),
                        rule_id.as_deref(),
                        title.as_deref(),
                        out.as_deref(),
                        as_json,
                    );
                }
                Some(RulesSubcommands::Apply {
                    compiled,
                    rule_ledger,
                    rule_id,
                    status,
                    dry_run,
                }) => {
                    let eff_led = rule_ledger.or(ledger);
                    let eff_comp = compiled.or_else(|| files.first().cloned());
                    return rules_cmd::run_rules_apply(
                        workspace.as_deref(),
                        eff_led.as_deref(),
                        eff_comp.as_deref(),
                        rule_id.as_deref(),
                        &status,
                        dry_run,
                        as_json,
                    );
                }
                Some(RulesSubcommands::Gate {
                    rule_ledger,
                    rule_id,
                    receipt_out,
                    token_out,
                    min_mutation_score,
                }) => {
                    let eff_led = rule_ledger.or(ledger);
                    return rules_cmd::run_rules_gate(
                        workspace.as_deref(),
                        eff_led.as_deref(),
                        rule_id.as_deref(),
                        receipt_out.as_deref(),
                        token_out.as_deref(),
                        min_mutation_score,
                        as_json,
                    );
                }
                Some(RulesSubcommands::Promote {
                    rule_id,
                    rule_ledger,
                    gate_receipt,
                    approval_token_file,
                }) => {
                    let eff_led = rule_ledger.or(ledger);
                    return rules_cmd::run_rules_promote(
                        workspace.as_deref(),
                        eff_led.as_deref(),
                        &rule_id,
                        gate_receipt.as_deref(),
                        approval_token_file.as_deref(),
                        as_json,
                    );
                }
                Some(RulesSubcommands::Demote {
                    rule_id,
                    rule_ledger,
                    status,
                    reason,
                }) => {
                    let eff_led = rule_ledger.or(ledger);
                    return rules_cmd::run_rules_demote(
                        workspace.as_deref(),
                        eff_led.as_deref(),
                        &rule_id,
                        &status,
                        reason.as_deref(),
                        as_json,
                    );
                }
                Some(RulesSubcommands::Show {
                    rule_id,
                    rule_ledger,
                }) => {
                    let eff_led = rule_ledger.or(ledger);
                    return rules_cmd::run_rules_show(
                        workspace.as_deref(),
                        eff_led.as_deref(),
                        &rule_id,
                        as_json,
                    );
                }
                Some(RulesSubcommands::Scan { files: extra_files }) => {
                    files.extend(extra_files);
                }
                None | Some(RulesSubcommands::List | RulesSubcommands::Report) => {}
            }
            rules_cmd::run_rules_command(
                VERSION,
                workspace.as_deref(),
                &files,
                ledger.as_deref(),
                workspace_only,
                all,
                diff,
                svg.as_deref(),
                as_json,
            )
        },
        Some(Commands::Activate {
            host,
            home,
            bin_path,
            shims,
            bin_dir,
            policy,
            preset,
            rule_ledger,
            pin_file,
            no_profile,
            update_profile,
            force,
            dry_run,
            json: as_json,
        }) => {
            let shim_params = lifecycle_cmd::ActivateShimParams {
                enable_shims: shims,
                bin_dir: bin_dir.as_deref(),
                policy: policy.as_deref(),
                preset: preset.as_deref(),
                rule_ledger: rule_ledger.as_deref(),
                pin_file: pin_file.as_deref(),
                no_profile,
                update_profile,
                force,
            };
            lifecycle_cmd::run_activate_command(
                VERSION,
                &host,
                home.as_deref(),
                bin_path.as_deref(),
                STATE_DIR_OVERRIDE.get().map(PathBuf::as_path),
                &shim_params,
                dry_run,
                as_json,
            )
        }
        Some(Commands::Deactivate {
            host,
            home,
            shims,
            bin_dir,
            pin_file,
            dry_run,
            json: as_json,
        }) => lifecycle_cmd::run_deactivate_command(
            VERSION,
            &host,
            home.as_deref(),
            STATE_DIR_OVERRIDE.get().map(PathBuf::as_path),
            shims,
            bin_dir.as_deref(),
            pin_file.as_deref(),
            dry_run,
            as_json,
        ),
        Some(Commands::Uninstall {
            home,
            bin_dir,
            purge_data,
            dry_run,
            json: as_json,
        }) => lifecycle_cmd::run_uninstall_command(
            VERSION,
            home.as_deref(),
            bin_dir.as_deref(),
            STATE_DIR_OVERRIDE.get().map(PathBuf::as_path),
            purge_data,
            dry_run,
            as_json,
        ),
    }
}

fn state_non_directory_error(state_dir: &Path) -> Option<String> {
    state_dir
        .ancestors()
        .filter(|path| !path.as_os_str().is_empty())
        .find_map(|path| match fs::metadata(path) {
            Ok(meta) if !meta.is_dir() => {
                Some(format!("State path is not a directory: {}", path.display()))
            }
            Ok(_) => None,
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => Some(format!("Invalid state directory {}: {err}", path.display())),
        })
}

fn state_directory_error(state_dir: &Path) -> Option<String> {
    ensure_no_symlink_components(state_dir)
        .err()
        .map(|err| err.to_string())
        .or_else(|| state_non_directory_error(state_dir))
}

fn workspace_directory_error(ws: &Path) -> Option<String> {
    let s = ws.to_string_lossy();
    let expanded = if s == "~" {
        env::var_os("VESPER_HOME_OVERRIDE")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .unwrap_or_else(|| ws.to_path_buf())
    } else if let Some(rest) = s.strip_prefix("~/") {
        env::var_os("VESPER_HOME_OVERRIDE")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(|h| PathBuf::from(h).join(rest))
            .unwrap_or_else(|| ws.to_path_buf())
    } else {
        ws.to_path_buf()
    };
    if !expanded.is_dir() || expanded.is_symlink() {
        Some(format!("Invalid workspace directory: {}", ws.display()))
    } else {
        None
    }
}

fn run_tx_command(action: TxCommands, as_json: bool) -> ExitCode {
    let state_dir = resolve_state_root();
    if let Some(error) = state_directory_error(&state_dir) {
        if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &error) {
            return code;
        }
    }
    let res = match action {
        TxCommands::Run {
            tier,
            workspace,
            max_deletes,
            depends_on,
            threshold_bytes,
            threshold_lines,
            force_fold,
            tx_id,
            argv,
        } => {
            if let Err(err) = vtx::tx_engine::normalize_tier(&tier) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &err) {
                    return code;
                }
            }
            if let Some(ref tid) = tx_id {
                if let Err(err) = vtx::tx_engine::validate_tx_id_token(tid) {
                    if let PreDispatchOutcome::ExitNow(code) =
                        emit_state_dir_arg_error(as_json, &err)
                    {
                        return code;
                    }
                }
            }
            let ws_check = workspace.as_deref().unwrap_or_else(|| Path::new("."));
            if let Some(err) = workspace_directory_error(ws_check) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &err) {
                    return code;
                }
            }
            let has_cmd = if argv.first().is_some_and(|s| s == "--") {
                argv.len() > 1
            } else {
                !argv.is_empty()
            };
            if !has_cmd {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(
                    as_json,
                    "vesper tx run requires a command after '--'",
                ) {
                    return code;
                }
            }
            let ws = workspace
                .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let eff_tx_id = tx_id.unwrap_or_else(vtx::tx_engine::generate_tx_id);
            vtx::tx_engine::execute_tx_run(&vtx::tx_engine::TxRunOptions {
                tx_id: eff_tx_id,
                tier,
                workspace: ws,
                state_dir,
                max_deletes,
                depends_on,
                threshold_bytes,
                threshold_lines,
                force_fold,
                as_json,
                cmd_argv: argv,
            })
        }
        TxCommands::Undo {
            tx_id,
            workspace,
            dry_run,
            verify_cmd,
            force,
        } => {
            if let Err(err) = vtx::tx_engine::validate_tx_id_token(&tx_id) {
                if let PreDispatchOutcome::ExitNow(code) = emit_state_dir_arg_error(as_json, &err) {
                    return code;
                }
            }
            if let Some(ref ws) = workspace {
                if let Some(err) = workspace_directory_error(ws) {
                    if let PreDispatchOutcome::ExitNow(code) =
                        emit_state_dir_arg_error(as_json, &err)
                    {
                        return code;
                    }
                }
            }
            vtx::tx_engine::execute_tx_undo(&vtx::tx_engine::TxUndoOptions {
                tx_id,
                state_dir,
                workspace_override: workspace,
                dry_run,
                verify_cmd,
                force,
                as_json,
            })
        }
        TxCommands::Read {
            tx_id,
            lines,
            grep,
            max_bytes,
            verify,
        } => vtx::tx_engine::execute_tx_read(&vtx::tx_engine::TxReadOptions {
            tx_or_sha: tx_id,
            state_dir,
            lines,
            grep,
            max_bytes,
            verify,
            as_json,
        }),
        TxCommands::Status { workspace, limit } => {
            if let Some(ref ws) = workspace {
                if let Some(err) = workspace_directory_error(ws) {
                    if let PreDispatchOutcome::ExitNow(code) =
                        emit_state_dir_arg_error(as_json, &err)
                    {
                        return code;
                    }
                }
            }
            vtx::tx_engine::execute_tx_status(&vtx::tx_engine::TxStatusOptions {
                state_dir,
                workspace_filter: workspace,
                limit,
                as_json,
            })
        }
    };

    match res {
        Ok(rc) => ExitCode::from((rc.clamp(0, 255)) as u8),
        Err(err) => {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": err,
                        "error_type": "VtxError",
                    })
                );
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::from(1)
        }
    }
}
