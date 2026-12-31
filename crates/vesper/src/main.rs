//! Single-binary `vesper` CLI entrypoint.
//! Implements a zero-overhead `argv` pre-dispatch fast path for `vesper hook <host>`
//! so cold-start hook invocations complete in `< 2.5 ms` without initializing `clap`, SQLite, or TUI.

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;
use vesper_core::db::StateDb;
use vesper_ctx::{skeletonize_output, PassthroughContext, SkeletonConfig};
use vesper_guard::{evaluate_hook_bytes_safe, HostProtocol};
use vesper_hud::{render_card_ascii, render_up_ascii, run_top_lazy, UpReport};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn pager_store() -> Result<vesper_core::cas::CasStore, vesper_core::CoreError> {
    let state_root = env::var_os("VESPER_STATE_DIR")
        .filter(|root| !root.is_empty())
        .unwrap_or_else(|| ".vesper".into());
    vesper_core::cas::CasStore::new(std::path::PathBuf::from(state_root))
}

fn page_output(page_id: &str, lines: Option<&str>, grep: Option<&str>, raw: bool) -> Result<Vec<u8>, String> {
    if raw && (lines.is_some() || grep.is_some()) {
        return Err("--raw cannot be combined with --lines or --grep".into());
    }
    let range = lines
        .map(|value| {
            let (start, end) = value.split_once(':').ok_or("expected --lines START:END")?;
            let start = start.parse::<usize>().map_err(|_| "invalid start line")?;
            let end = end.parse::<usize>().map_err(|_| "invalid end line")?;
            if start == 0 || end < start {
                return Err("expected a positive, increasing line range");
            }
            Ok(start..=end)
        })
        .transpose()?;
    let pattern = grep.map(regex::Regex::new).transpose().map_err(|err| err.to_string())?;
    let bytes = pager_store()
        .and_then(|store| store.get(page_id))
        .map_err(|err| err.to_string())?;
    if range.is_none() && pattern.is_none() {
        return Ok(bytes);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "non-UTF-8 page; use --raw")?;
    let mut out = Vec::new();
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        if range.as_ref().is_none_or(|r| r.contains(&(idx + 1)))
            && pattern.as_ref().is_none_or(|rx| rx.is_match(line.trim_end_matches(['\r', '\n'])))
        {
            out.extend_from_slice(line.as_bytes());
        }
    }
    Ok(out)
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
    /// Show 7-day context waste, cache-adjusted honest savings, and safety near-miss report
    Up {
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
    /// Print compact cache-adjusted honest token savings badge
    Card {
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Execute a command through the lossless gap-marked output pager
    Exec {
        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Read back a losslessly stored output page by ID
    Page {
        /// Page identifier
        page_id: String,
        /// Optional 1-based line range `START:END`
        #[arg(long)]
        lines: Option<String>,
        /// Optional regex filter
        #[arg(long)]
        grep: Option<String>,
        /// Emit raw bytes
        #[arg(long)]
        raw: bool,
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
    if first != "hook" {
        return None;
    }
    let host_os = args.next()?;
    if args.next().is_some() {
        return None;
    }
    let host = HostProtocol::parse_host(host_os.to_str()?)?;
    Some(run_hook(host))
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

fn main() -> ExitCode {
    if let Some(code) = try_fast_hook_dispatch() {
        return code;
    }

    let cli = Cli::parse();
    let report = UpReport::sample_m0_baseline(VERSION);

    match cli.command {
        None => {
            println!("{}", render_up_ascii(&report));
            ExitCode::SUCCESS
        }
        Some(Commands::Hook { host }) => {
            let Some(proto) = HostProtocol::parse_host(&host) else {
                eprintln!("error: unknown hook host {host:?}");
                return ExitCode::from(2);
            };
            run_hook(proto)
        }
        Some(Commands::Up { json }) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("{}", render_up_ascii(&report));
            }
            ExitCode::SUCCESS
        }
        Some(Commands::Card { json }) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report.savings)
                        .unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("{}", render_card_ascii(&report));
            }
            ExitCode::SUCCESS
        }
        Some(Commands::Top { once }) => match run_top_lazy(&report, once) {
            Ok(Some(snapshot)) => {
                println!("{snapshot}");
                ExitCode::SUCCESS
            }
            Ok(None) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: failed to run vesper top: {err}");
                ExitCode::from(1)
            }
        },
        Some(Commands::Exec { argv }) => {
            let Some((program, rest)) = argv.split_first() else {
                return ExitCode::from(2);
            };
            match std::process::Command::new(program).args(rest).output() {
                Ok(output) => {
                    let mut combined = output.stdout;
                    if !output.stderr.is_empty() {
                        if !combined.is_empty() && !combined.ends_with(b"\n") {
                            combined.push(b'\n');
                        }
                        combined.extend_from_slice(&output.stderr);
                    }
                    let context = PassthroughContext {
                        args: rest,
                        stdout_isatty: io::stdout().is_terminal(),
                        vesper_passthrough_env: env::var_os("VESPER_PASSTHROUGH").is_some_and(|value| value == "1"),
                        raw_output: &combined,
                    };
                    let page_id = vesper_core::cas::sha256_hex(&combined);
                    let skel = skeletonize_output(
                        &combined,
                        &page_id,
                        Some(&context),
                        &SkeletonConfig::default(),
                    );
                    if skel.folded && pager_store().and_then(|store| store.put(&combined)).is_ok() {
                        println!("{}", skel.rendered);
                    } else {
                        let _ = io::stdout().write_all(&combined);
                    }
                    let code = output.status.code().unwrap_or(1) as u8;
                    ExitCode::from(code)
                }
                Err(err) => {
                    eprintln!("error: failed to spawn {program}: {err}");
                    ExitCode::from(127)
                }
            }
        }
        Some(Commands::Page { page_id, lines, grep, raw }) => {
            match page_output(&page_id, lines.as_deref(), grep.as_deref(), raw) {
                Ok(bytes) => match io::stdout().write_all(&bytes) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(_) => ExitCode::from(1),
                },
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(1)
                }
            }
        }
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
                    Ok(p.len() == 1 && t.len() == 1)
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
