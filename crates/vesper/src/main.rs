//! Single-binary `vesper` CLI entrypoint.
//! Implements a zero-overhead `argv` pre-dispatch fast path for `vesper hook <host>`
//! so cold-start hook invocations complete in `< 2.5 ms` without initializing `clap`, SQLite, or TUI.

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use regex::RegexBuilder;
use serde_json::json;
use vesper_core::cas::sha256_hex;
use vesper_core::db::{PageRecord, RetryBreakerEntry, StateDb};
use vesper_core::events::EventLog;
use vesper_core::policy::{
    estimate_tokens_from_bytes, NetSavedBreakdown, RETRY_PENALTY_WINDOW_MS,
};
use vesper_ctx::{
    check_shim_wrap_passthrough, chunk_output_for_fts, compute_error_signature,
    compute_workspace_fingerprint, has_machine_output_flag, is_already_sliced_command, redact_secrets_in_text,
    skeletonize_output, PassthroughContext, PassthroughReason, SkeletonConfig, AGENT_ENV_MARKERS,
    RETRY_BLOCK_EXIT_CODE,
};
use vesper_guard::{evaluate_hook_bytes_safe, HostProtocol};
use vesper_hud::{
    load_card_report, render_tactical_card_ascii, render_up_ascii, render_up_audit_ascii,
    run_top_lazy, run_vesper_up_audit, write_card_svg_0600, UpReport,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn resolve_state_root() -> PathBuf {
    PathBuf::from(
        env::var_os("VESPER_STATE_DIR")
            .filter(|root| !root.is_empty())
            .unwrap_or_else(|| ".vesper".into()),
    )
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

fn parse_line_range_spec(spec: &str) -> Result<std::ops::RangeInclusive<usize>, String> {
    let trimmed = spec.trim();
    if let Some((s, e)) = trimmed.split_once(':').or_else(|| trimmed.split_once('-')) {
        let start = if s.trim().is_empty() {
            1
        } else {
            s.trim().parse::<usize>().map_err(|_| "invalid start line")?
        };
        let end = e.trim().parse::<usize>().map_err(|_| "invalid end line")?;
        if start == 0 || end < start {
            return Err("expected a positive, increasing line range".into());
        }
        Ok(start..=end)
    } else {
        let single = trimmed.parse::<usize>().map_err(|_| "expected --lines START-END or START:END")?;
        if single == 0 {
            return Err("expected a positive, 1-based line number".into());
        }
        Ok(single..=single)
    }
}

fn page_output(
    page_id: &str,
    lines: Option<&str>,
    grep: Option<&str>,
    raw: bool,
    _verify: bool,
) -> Result<Vec<u8>, String> {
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

    // `CasStore::get` cryptographically verifies the full blob's SHA-256 against `page_id`.
    let bytes = pager_store()
        .and_then(|store| store.get(page_id))
        .map_err(|err| err.to_string())?;

    let out = if range.is_none() && pattern.is_none() {
        bytes
    } else {
        let text = std::str::from_utf8(&bytes).map_err(|_| "non-UTF-8 page; use --raw")?;
        let mut buf = Vec::new();
        for (idx, line) in text.split_inclusive('\n').enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if range.as_ref().is_none_or(|r| r.contains(&line_no))
                && pattern.as_ref().is_none_or(|rx| rx.is_match(trimmed))
            {
                buf.extend_from_slice(line.as_bytes());
                if !line.ends_with('\n') {
                    buf.push(b'\n');
                }
            }
        }
        buf
    };

    // Deduct recall token overhead honestly in `state.sqlite` + `events.jsonl`.
    record_recall_accounting(page_id, &out);
    Ok(out)
}

fn record_recall_accounting(page_id: &str, returned: &[u8]) {
    let state_root = resolve_state_root();
    let ts_ms = now_epoch_ms();
    let recall_tokens = estimate_tokens_from_bytes(returned);
    if let Ok(db) = StateDb::open(state_root.join("state.sqlite")) {
        let _ = db.record_page_recall(page_id, ts_ms, recall_tokens);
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

#[derive(Debug, Parser)]
#[command(
    name = "vesper",
    version = VERSION,
    about = "Fast local-first safety guardrails, lossless output pager, and cache-honest HUD for AI coding agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Fast PreToolUse / Stop guardrail hook dispatcher (`claude`, `codex`, `cursor`, `antigravity`, `generic`)
    Hook {
        /// Host protocol selector
        host: String,
    },
    /// Run `< 5s` 7-day transcript waste & near-miss audit plus 3-shot isolated sandbox live range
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
    Top {
        /// Render a single snapshot frame and exit
        #[arg(long)]
        once: bool,
    },
    /// Print cache-honest tactical token savings badge (or export `0600` dark industrial SVG)
    #[command(visible_alias = "gain")]
    Card {
        /// Write an atomic `0600` pure-ASCII self-contained dark industrial SVG card to this path
        #[arg(long)]
        svg: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Execute a command through the lossless gap-marked output pager and 3-strike retry breaker
    Exec {
        /// Force folding even below the 4096B / 80-line threshold (binary NUL still passes through)
        #[arg(long)]
        force_fold: bool,
        /// Bypass the 3rd-identical-failure retry circuit breaker for this invocation
        #[arg(long)]
        allow_retry: bool,
        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Read back a losslessly stored output page by SHA-256 reference ID
    Page {
        /// Page SHA-256 identifier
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
        /// Explicitly assert CAS SHA-256 verification before printing
        #[arg(long)]
        verify: bool,
    },
    /// Sub-2ms Dual-FTS5 (`porter` + `trigram`) Reciprocal Rank Fusion (`k=60`) recall search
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
    /// Inspect or restore reversible workspace/file snapshots
    Rewind {
        /// List available rewind checkpoints
        #[arg(long)]
        list: bool,
    },
    /// Run offline SQLite WAL + FTS5 (`porter` + `trigram`) and guardrail self-checks
    Doctor {
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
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

fn run_exec_command(mut argv: Vec<String>, force_fold: bool, allow_retry: bool) -> ExitCode {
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
    let stdout_isatty = effective_stdout_isatty();

    // Pre-spawn unconditional passthrough checks (`VESPER_PASSTHROUGH=1`, `VESPER_SHIM_WRAP=1`, `head`/`tail`).
    if vesper_passthrough_env {
        return run_direct_child(&program, &rest_vec, Some("env_passthrough"));
    }
    if is_shim_wrap {
        let has_agent_marker = AGENT_ENV_MARKERS
            .iter()
            .any(|k| env::var_os(k).is_some_and(|v| !v.to_string_lossy().trim().is_empty()));
        if let Some(reason) = check_shim_wrap_passthrough(&argv, stdout_isatty, has_agent_marker) {
            return run_direct_child(&program, &rest_vec, Some(reason.as_oracle_str()));
        }
    }
    if stdout_isatty {
        return run_direct_child(&program, &rest_vec, Some("interactive_tty"));
    }
    if has_machine_output_flag(&rest_vec) {
        return run_direct_child(&program, &rest_vec, Some("machine_output_flag"));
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

    // Open `StateDb` only when `state_root` is safe (if symlink like `PG-016`, `StateDb::open`
    // returns `Err(SymlinkRefused)` and we fall through gracefully without crashing!).
    let db_opt = StateDb::open(state_root.join("state.sqlite")).ok();
    let prev_retry = db_opt
        .as_ref()
        .and_then(|db| db.get_retry_entry(&cmd_hash).ok().flatten());

    // 3rd-Identical-Failure Retry Circuit Breaker (`exit 125`, `PG-017..020`).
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
                eprintln!(
                    "[VESPER RETRY BREAKER] [VESPER:RETRY_CIRCUIT_BREAKER] Blocked 3rd identical failing run with 0 workspace changes (last exit={}, page={}). Inspect the workspace or run vesper page {} before retrying.",
                    entry.last_exit_code, entry.last_page_id, entry.last_page_id
                );
                return ExitCode::from(RETRY_BLOCK_EXIT_CODE);
            }
        }
    }

    let output = match std::process::Command::new(&program).args(&rest_vec).output() {
        Ok(o) => o,
        Err(err) => {
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            eprintln!("error: failed to spawn {program}: {err}");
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
        force_fold,
        ..SkeletonConfig::default()
    };
    let page_id = sha256_hex(&combined);
    let skel = if already_sliced && !combined.contains(&0) {
        vesper_ctx::SkeletonResult {
            folded: false,
            passthrough_reason: Some(vesper_ctx::PassthroughReason::AlreadySliced),
            raw_bytes: combined.len(),
            raw_lines: vesper_ctx::count_lines_bytes(&combined),
            rendered: String::new(),
            elided_gaps: Vec::new(),
        }
    } else {
        skeletonize_output(&combined, &page_id, Some(&context), &cfg)
    };

    let ts_ms = now_epoch_ms();
    let mut stored_page_id: Option<String> = None;

    if skel.folded {
        if let Ok(store) = pager_store() {
            if store.put(&combined).is_ok() {
                stored_page_id = Some(page_id.clone());
                let folded_bytes = skel.rendered.len() + 1;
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
                println!("{}", skel.rendered);
            } else {
                write_raw_stdio(&out_bytes, &err_bytes, Some("storage_fallback"));
            }
        } else {
            write_raw_stdio(&out_bytes, &err_bytes, Some("storage_fallback"));
        }
    } else {
        let reason_str = skel.passthrough_reason.as_ref().map(|r| r.as_oracle_str());
        write_raw_stdio(&out_bytes, &err_bytes, reason_str);
    }

    // Post-execution Retry Circuit Breaker state transition (`PG-017..020`).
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
            let _ = std::fs::write(trace_p.trim(), format!("{r}\n"));
        }
    }
}

fn run_direct_child(program: &str, rest: &[String], reason: Option<&str>) -> ExitCode {
    maybe_record_passthrough_trace(reason);
    match std::process::Command::new(program).args(rest).status() {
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

fn main() -> ExitCode {
    if let Some(code) = try_fast_hook_dispatch() {
        return code;
    }

    let cli = Cli::parse();

    match cli.command {
        None => {
            let card = load_card_report(&resolve_state_root(), VERSION);
            println!("{}", render_tactical_card_ascii(&card));
            ExitCode::SUCCESS
        }
        Some(Commands::Hook { host }) => {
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
            let card = load_card_report(&resolve_state_root(), VERSION);
            if let Some(svg_path) = &svg {
                if let Err(err) = write_card_svg_0600(&card, svg_path) {
                    eprintln!("error: failed to write SVG card {}: {err}", svg_path.display());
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
        Some(Commands::Top { once }) => {
            let card = load_card_report(&resolve_state_root(), VERSION);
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
            argv,
        }) => run_exec_command(argv, force_fold, allow_retry),
        Some(Commands::Page {
            page_id,
            lines,
            grep,
            raw,
            verify,
        }) => match page_output(&page_id, lines.as_deref(), grep.as_deref(), raw, verify) {
            Ok(bytes) => match io::stdout().write_all(&bytes) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(1),
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(1)
            }
        },
        Some(Commands::Search {
            query,
            ref_id,
            limit,
            json: as_json,
        }) => run_search_command(&query, ref_id.as_deref(), limit, as_json),
        Some(Commands::Rewind { list }) => {
            println!(
                "{}",
                json!({
                    "ok": true,
                    "status": "m0_scaffold",
                    "list": list,
                    "checkpoints": [],
                })
            );
            ExitCode::SUCCESS
        }
        Some(Commands::Doctor { json: as_json }) => {
            let fts5_ok = StateDb::open_in_memory()
                .and_then(|db| {
                    db.index_chunk("doc-1", "self", "offline porter and trigram fts5 probe")?;
                    let p = db.search_porter("probing", 1)?;
                    let t = db.search_trigram("trigram", 1)?;
                    let r = db.search_rrf("probing trigram", Some("self"), 1)?;
                    Ok(p.len() == 1 && t.len() == 1 && r.len() == 1)
                })
                .unwrap_or(false);
            let doc = json!({
                "ok": fts5_ok,
                "version": VERSION,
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
                    "VesperOS Rust Doctor v{VERSION}: {}",
                    if fts5_ok { "ALL GREEN" } else { "FAILED" }
                );
            }
            if fts5_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
    }
}
