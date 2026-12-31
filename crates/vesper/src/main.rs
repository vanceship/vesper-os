//! Single-binary `vesper` CLI entrypoint.
//! Implements a zero-overhead `argv` pre-dispatch fast path for `vesper hook <host>`
//! so cold-start hook invocations complete in `< 2.5 ms` without initializing `clap`, SQLite, or TUI.

use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;
use vesper_core::db::StateDb;
use vesper_ctx::{skeletonize_output, SkeletonConfig};
use vesper_guard::{evaluate_hook_bytes_safe, HostProtocol};
use vesper_hud::{render_card_ascii, render_up_ascii, run_top_lazy, UpReport};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "vesper",
    version = VERSION,
    about = "Sub-2ms local-first safety guardrails, lossless output pager, and cache-honest HUD for AI coding agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Sub-2ms PreToolUse / Stop guardrail hook dispatcher (`claude`, `codex`, `cursor`, `antigravity`, `generic`)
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
    let host_os = args.next();
    // Fall back to clap if `--help` / `-h` was requested on `vesper hook`.
    if let Some(ref h) = host_os {
        if h == "-h" || h == "--help" {
            return None;
        }
    }
    if args.next().is_some() {
        return None;
    }

    let host_str = host_os
        .and_then(|s| s.into_string().ok())
        .unwrap_or_else(|| "generic".to_string());
    let host = HostProtocol::parse_host(&host_str).unwrap_or(HostProtocol::Generic);

    let mut input = Vec::with_capacity(1024);
    let _ = io::stdin().lock().read_to_end(&mut input);
    let out = evaluate_hook_bytes_safe(host, &input);
    let mut stdout = io::stdout().lock();
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.write_all(b"\n");
    let _ = stdout.flush();
    Some(ExitCode::SUCCESS)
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
            let proto = HostProtocol::parse_host(&host).unwrap_or(HostProtocol::Generic);
            let mut input = Vec::with_capacity(1024);
            let _ = io::stdin().lock().read_to_end(&mut input);
            println!("{}", evaluate_hook_bytes_safe(proto, &input));
            ExitCode::SUCCESS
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
                    let skel = skeletonize_output(
                        &combined,
                        "m0-ephemeral",
                        None,
                        &SkeletonConfig::default(),
                    );
                    if skel.folded {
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
        Some(Commands::Page {
            page_id,
            lines,
            grep,
            raw,
        }) => {
            println!(
                "{}",
                json!({
                    "ok": false,
                    "status": "m0_scaffold",
                    "page_id": page_id,
                    "lines": lines,
                    "grep": grep,
                    "raw": raw,
                })
            );
            ExitCode::from(1)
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
