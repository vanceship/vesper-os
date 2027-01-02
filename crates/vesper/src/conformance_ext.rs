//! Pure-Rust stdlib conformance harness endpoints (`__conformance`, hidden).
//!
//! Executes PolicyIR unit truth tables, 127.0.0.1 5-lock read-only HTTP cockpit vectors,
//! and Poteto blind-pack / conservative unblinding / PRINCIPLES+GOALS 4-element validators
//! strictly inside the compiled `vesper` Rust binary (`0` external network crates).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use vesper_core::cas::sha256_hex;
use vesper_core::fs_safe::{atomic_write_0600, read_bytes_nofollow};
use vesper_core::policy::evaluate_ratchet_cell;
use vesper_ctx::{count_lines_bytes, skeletonize_output, SkeletonConfig};

const CSP_HEADER: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("Content-Security-Policy", CSP_HEADER),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
];

const SHELL_HTML: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>VesperOS Cockpit</title></head><body><main id=\"cockpit-root\">VesperOS Read-Only Local Cockpit</main></body></html>";

const EXAM_LEAK_TOKENS: &[&str] = &[
    "ablate",
    "ablation",
    "with_rule",
    "without_rule",
    "treatment",
    "control_group",
    "candidate_rule",
    "baseline_arm",
];

const JUDGE_FRAME: &str = "Compare Response_A and Response_B solely on correctness, clarity, and adherence to the task.\nOutput a single line: WINNER: A, WINNER: B, or WINNER: TIE.";

#[derive(Debug, Subcommand)]
pub enum ConformanceAction {
    /// Evaluate a single 3x4 prompt-budget ratchet cell
    RatchetCell {
        #[arg(long)]
        old_bytes: usize,
        #[arg(long)]
        new_bytes: usize,
        #[arg(long)]
        budget: usize,
        #[arg(long)]
        same_content: bool,
        #[arg(long)]
        allow_flat_rewrite: bool,
    },
    /// Classify a prompt clause into mechanical vs judgment PolicyIR
    ClassifyClause {
        #[arg(long)]
        clause: String,
    },
    /// Escape JSON for safe inline HTML `<script>` embedding
    CockpitScriptEscape,
    /// Read a folded page strictly read-only with SHA-256 verification and boundary redaction
    CockpitPageReadonly {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        page_id: String,
        #[arg(long, default_value_t = 65536)]
        max_preview_bytes: usize,
    },
    /// Run 127.0.0.1 read-only 5-lock HTTP server until stdin closes or idle timeout expires
    CockpitServe {
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value_t = 30)]
        idle_timeout_secs: u64,
    },
    /// Build position-swapped blind A/B ablation pack
    AblatePack {
        #[arg(long)]
        rule_file: PathBuf,
        #[arg(long)]
        tasks_json: PathBuf,
        #[arg(long)]
        pack_dir: PathBuf,
        #[arg(long, default_value_t = 3)]
        min_tasks: usize,
    },
    /// Score unblinded position-swapped A/B ablation judgments conservatively
    AblateScore {
        #[arg(long)]
        pack_dir: PathBuf,
        #[arg(long)]
        judgments: PathBuf,
        #[arg(long, default_value_t = 3)]
        min_tasks: usize,
    },
    /// Validate PRINCIPLES.md binary trade-offs and GOALS.md 4-element anti-placeholder contract
    PrinciplesCheck {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long, default_value_t = 6000)]
        max_bytes: usize,
        #[arg(long, default_value_t = 100)]
        max_lines: usize,
    },
}

pub fn run_conformance_action(action: ConformanceAction) -> ExitCode {
    match action {
        ConformanceAction::RatchetCell {
            old_bytes,
            new_bytes,
            budget,
            same_content,
            allow_flat_rewrite,
        } => {
            let (allowed, verdict) = evaluate_ratchet_cell(
                old_bytes,
                new_bytes,
                budget,
                same_content,
                allow_flat_rewrite,
            );
            println!(
                "{}",
                json!({
                    "allowed": allowed,
                    "verdict": verdict,
                })
            );
            ExitCode::SUCCESS
        }
        ConformanceAction::ClassifyClause { clause } => {
            let res = crate::rules_cmd::classify_clause_json(&clause);
            println!("{res}");
            ExitCode::SUCCESS
        }
        ConformanceAction::CockpitScriptEscape => {
            let mut buf = String::new();
            if io::stdin().read_to_string(&mut buf).is_err() {
                return ExitCode::from(2);
            }
            let Ok(val) = serde_json::from_str::<Value>(&buf) else {
                return ExitCode::from(2);
            };
            print!("{}", safe_json_for_script(&val));
            ExitCode::SUCCESS
        }
        ConformanceAction::CockpitPageReadonly {
            state_dir,
            page_id,
            max_preview_bytes,
        } => match read_page_readonly(&state_dir, &page_id, max_preview_bytes) {
            Ok(doc) => {
                println!("{doc}");
                ExitCode::SUCCESS
            }
            Err((code, msg)) => {
                eprintln!("error({code}): {msg}");
                ExitCode::from(1)
            }
        },
        ConformanceAction::CockpitServe {
            port,
            workspace,
            state_dir,
            idle_timeout_secs,
        } => run_cockpit_server(port, &workspace, &state_dir, idle_timeout_secs),
        ConformanceAction::AblatePack {
            rule_file,
            tasks_json,
            pack_dir,
            min_tasks,
        } => match build_blind_pack(&rule_file, &tasks_json, &pack_dir, min_tasks) {
            Ok(doc) => {
                println!("{doc}");
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::from(2)
            }
        },
        ConformanceAction::AblateScore {
            pack_dir,
            judgments,
            min_tasks,
        } => match score_judgments(&pack_dir, &judgments, min_tasks) {
            Ok(doc) => {
                println!("{doc}");
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::from(2)
            }
        },
        ConformanceAction::PrinciplesCheck {
            workspace,
            max_bytes,
            max_lines,
        } => {
            let (doc, rc) = validate_principles_goals(&workspace, max_bytes, max_lines);
            println!("{doc}");
            ExitCode::from(rc)
        }
    }
}

pub fn safe_json_for_script(val: &Value) -> String {
    let raw = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("\\u0026"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 128 => out.push(c),
            c => {
                let mut u16_buf = [0u16; 2];
                for u in c.encode_utf16(&mut u16_buf) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
    }
    out
}

fn cockpit_redaction_patterns() -> &'static (Vec<Regex>, Regex) {
    static PATS: OnceLock<(Vec<Regex>, Regex)> = OnceLock::new();
    PATS.get_or_init(|| {
        let pem_pat = format!(
            "{}{}{}{}",
            "-----BE",
            "GIN (?:[A-Z0-9]+ )*PRIV",
            "ATE KEY-----[\\s\\S]*?-----END (?:[A-Z0-9]+ )*PRIV",
            "ATE KEY-----"
        );
        let gh_pat = format!(
            "{}{}",
            "\\b(?:gh[pousr]_[A-Za-z0-9]{20,}|git",
            "hub_pat_[A-Za-z0-9_]{20,})\\b"
        );
        let aws_pat = format!("{}{}", "\\b(?:AK", "IA|ASIA)[0-9A-Z]{16}\\b");
        let gcp_pat = format!("{}{}", "\\bAI", "za[0-9A-Za-z_-]{30,}\\b");
        let slack_pat = format!("{}{}", "\\bxo", "x[baprs]-[A-Za-z0-9-]{10,}\\b");
        let jwt_pat = format!(
            "{}{}",
            "\\beyJ[A-Za-z0-9_-]{10,}\\.ey",
            "J[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\b"
        );
        let list = vec![
            Regex::new(&pem_pat).expect("pem regex"),
            Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}").expect("bearer regex"),
            Regex::new(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b").expect("sk regex"),
            Regex::new(&gh_pat).expect("gh regex"),
            Regex::new(&aws_pat).expect("aws regex"),
            Regex::new(&gcp_pat).expect("gcp regex"),
            Regex::new(&slack_pat).expect("slack regex"),
            Regex::new(&jwt_pat).expect("jwt regex"),
        ];
        let kv = Regex::new(
            r#"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s'"`]+|'[^']*'|"[^"]*")"#,
        )
        .expect("kv regex");
        (list, kv)
    })
}

fn redact_cockpit_text(input: &str) -> String {
    let (pats, kv) = cockpit_redaction_patterns();
    let mut out = input.to_string();
    for re in pats {
        out = re.replace_all(&out, "[REDACTED]").into_owned();
    }
    out = kv.replace_all(&out, "$1=[REDACTED]").into_owned();
    if let Ok(home) = env::var("HOME") {
        if !home.is_empty() && home != "/" && out.contains(&home) {
            out = out.replace(&home, "~");
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_page_id(page_id: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^(?:(?:pg|page)-[A-Za-z0-9_-]{4,64}|[0-9a-f]{64})$").expect("page id regex")
    });
    re.is_match(page_id)
}

fn truncate_utf8_at_most(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn read_page_readonly(
    state_dir: &Path,
    page_id: &str,
    max_preview_bytes: usize,
) -> Result<Value, (u16, String)> {
    if !is_valid_page_id(page_id) {
        return Err((400, format!("Invalid page_id: {page_id}")));
    }
    let pages_dir = state_dir.join("pages");
    if fs::symlink_metadata(state_dir).is_ok_and(|m| m.file_type().is_symlink())
        || fs::symlink_metadata(&pages_dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
    {
        return Err((404, "Page not found".to_string()));
    }
    let meta_path = pages_dir.join(format!("{page_id}.json"));
    let log_path = pages_dir.join(format!("{page_id}.log"));
    let meta_bytes =
        read_bytes_nofollow(&meta_path).map_err(|_| (404u16, "Page not found".to_string()))?;
    let raw_data =
        read_bytes_nofollow(&log_path).map_err(|_| (404u16, "Page not found".to_string()))?;
    let meta: Value = serde_json::from_slice(&meta_bytes)
        .map_err(|_| (400u16, "Corrupt page metadata".to_string()))?;
    if meta.get("page_id").and_then(Value::as_str) != Some(page_id) {
        return Err((400, "Corrupt page metadata".to_string()));
    }
    let expected_sha = meta.get("sha256").and_then(Value::as_str).unwrap_or("");
    let actual_sha = sha256_hex(&raw_data);
    if expected_sha.is_empty() || !constant_time_eq(actual_sha.as_bytes(), expected_sha.as_bytes())
    {
        return Err((
            409,
            "Page SHA-256 mismatch; unverified bytes withheld".to_string(),
        ));
    }

    let raw_lines = count_lines_bytes(&raw_data);
    let skel = skeletonize_output(&raw_data, page_id, None, &SkeletonConfig::default());
    let window_len = raw_data.len().min(max_preview_bytes.saturating_mul(2));
    let preview_src = String::from_utf8_lossy(&raw_data[..window_len]);
    let redacted_preview = redact_cockpit_text(&preview_src);
    let preview_sliced = truncate_utf8_at_most(&redacted_preview, max_preview_bytes);
    let exit_code = meta.get("exit_code").and_then(Value::as_i64).unwrap_or(0);

    Ok(json!({
        "ok": true,
        "page_id": page_id,
        "exit_code": exit_code,
        "raw_bytes": raw_data.len(),
        "raw_lines": raw_lines,
        "sha256": actual_sha,
        "sha256_verified": true,
        "folded_text": redact_cockpit_text(&skel.rendered),
        "raw_preview": preview_sliced,
        "raw_truncated": raw_data.len() > max_preview_bytes,
        "cli_hint": format!("vesper page {page_id} --lines 1:80"),
    }))
}

fn generate_auth_token() -> String {
    let mut seed = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut seed);
    } else {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut h = Sha256::new();
        h.update(nanos.to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        seed.copy_from_slice(&h.finalize());
    }
    hex::encode(seed)
}

fn write_http_response(
    stream: &mut TcpStream,
    is_head: bool,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        _ => "Error",
    };
    let mut hdr = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in SECURITY_HEADERS {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str(&format!("Content-Type: {content_type}\r\n"));
    hdr.push_str(&format!("Content-Length: {}\r\n", body.len()));
    hdr.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !is_head {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn write_json_response(
    stream: &mut TcpStream,
    is_head: bool,
    status: u16,
    payload: &Value,
    extra_headers: &[(&str, &str)],
) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(
        stream,
        is_head,
        status,
        "application/json; charset=utf-8",
        &body,
        extra_headers,
    );
}

fn parse_query_map(query: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if query.is_empty() {
        return map;
    }
    for part in query.split('&') {
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        map.entry(k.to_string()).or_default().push(v.to_string());
    }
    map
}

fn handle_cockpit_conn(
    mut stream: TcpStream,
    bound_port: u16,
    auth_token: &str,
    workspace: &Path,
    state_dir: &Path,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim_end_matches(['\r', '\n']).split_whitespace().collect();
    if parts.len() < 2 {
        write_json_response(
            &mut stream,
            false,
            400,
            &json!({"ok": false, "error": "Malformed request line"}),
            &[],
        );
        return;
    }
    let method = parts[0];
    let target = parts[1];
    let is_head = method == "HEAD";

    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    loop {
        let mut line = String::new();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_string());
        }
    }

    // Lock 1: Exact single Host header check before method or token
    let host_ok = match headers.get("host") {
        Some(vals) if vals.len() == 1 => {
            let h = &vals[0];
            !h.is_empty()
                && h.is_ascii()
                && !h.chars().any(char::is_whitespace)
                && !h.contains('@')
                && !h.ends_with('.')
                && (h == &format!("127.0.0.1:{bound_port}")
                    || h.eq_ignore_ascii_case(&format!("localhost:{bound_port}")))
        }
        _ => false,
    };
    if !host_ok {
        write_json_response(
            &mut stream,
            is_head,
            403,
            &json!({"ok": false, "error": "Forbidden Host header"}),
            &[],
        );
        return;
    }

    // Lock 2: Origin & Sec-Fetch-Site check before method
    let origins = headers.get("origin").cloned().unwrap_or_default();
    let sfs = headers.get("sec-fetch-site").cloned().unwrap_or_default();
    let origin_ok = origins.len() <= 1
        && sfs.len() <= 1
        && (origins.is_empty()
            || origins[0] == format!("http://127.0.0.1:{bound_port}")
            || origins[0].eq_ignore_ascii_case(&format!("http://localhost:{bound_port}")))
        && (sfs.is_empty()
            || matches!(
                sfs[0].trim().to_ascii_lowercase().as_str(),
                "same-origin" | "none"
            ));
    if !origin_ok {
        write_json_response(
            &mut stream,
            is_head,
            403,
            &json!({"ok": false, "error": "Forbidden cross-origin request"}),
            &[],
        );
        return;
    }

    // Lock 3: GET / HEAD only (405 with Allow: GET, HEAD and zero CORS)
    if !matches!(method, "GET" | "HEAD") {
        write_json_response(
            &mut stream,
            false,
            405,
            &json!({"ok": false, "error": "Method not allowed"}),
            &[("Allow", "GET, HEAD")],
        );
        return;
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let qs = parse_query_map(query);

    if path == "/" {
        if !query.is_empty() {
            write_json_response(
                &mut stream,
                is_head,
                403,
                &json!({"ok": false, "error": "Query parameters forbidden on shell route"}),
                &[],
            );
            return;
        }
        write_http_response(
            &mut stream,
            is_head,
            200,
            "text/html; charset=utf-8",
            SHELL_HTML.as_bytes(),
            &[],
        );
        return;
    }

    if matches!(path, "/api/snapshot" | "/api/page" | "/api/xray.svg") {
        if qs.contains_key("token") || qs.contains_key("t") {
            write_json_response(
                &mut stream,
                is_head,
                403,
                &json!({"ok": false, "error": "Token query parameter forbidden; use X-Vesper-Token header"}),
                &[],
            );
            return;
        }
        let tok_ok = match headers.get("x-vesper-token") {
            Some(vals) if vals.len() == 1 && !vals[0].is_empty() => {
                constant_time_eq(vals[0].as_bytes(), auth_token.as_bytes())
            }
            _ => false,
        };
        if !tok_ok {
            write_json_response(
                &mut stream,
                is_head,
                403,
                &json!({"ok": false, "error": "Missing or invalid X-Vesper-Token header"}),
                &[],
            );
            return;
        }

        if path == "/api/snapshot" {
            let ws_name = workspace
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(".");
            let snap = json!({
                "ok": true,
                "schema_version": "1.0",
                "version": env!("CARGO_PKG_VERSION"),
                "offline": false,
                "workspace_name": redact_cockpit_text(ws_name),
            });
            write_json_response(&mut stream, is_head, 200, &snap, &[]);
            return;
        }

        if path == "/api/page" {
            let Some(ids) = qs.get("id") else {
                write_json_response(
                    &mut stream,
                    is_head,
                    400,
                    &json!({"ok": false, "error": "Missing page id"}),
                    &[],
                );
                return;
            };
            if ids.len() != 1 || ids[0].is_empty() {
                write_json_response(
                    &mut stream,
                    is_head,
                    400,
                    &json!({"ok": false, "error": "Missing page id"}),
                    &[],
                );
                return;
            }
            match read_page_readonly(state_dir, &ids[0], 65536) {
                Ok(doc) => write_json_response(&mut stream, is_head, 200, &doc, &[]),
                Err((code, msg)) => write_json_response(
                    &mut stream,
                    is_head,
                    code,
                    &json!({"ok": false, "error": msg}),
                    &[],
                ),
            }
            return;
        }

        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"640\" height=\"360\"></svg>";
        write_http_response(
            &mut stream,
            is_head,
            200,
            "image/svg+xml; charset=utf-8",
            svg,
            &[("Content-Disposition", "attachment; filename=\"vesper-xray.svg\"")],
        );
        return;
    }

    write_json_response(
        &mut stream,
        is_head,
        404,
        &json!({"ok": false, "error": "Not found"}),
        &[],
    );
}

fn run_cockpit_server(
    port: u16,
    workspace: &Path,
    state_dir: &Path,
    idle_timeout_secs: u64,
) -> ExitCode {
    let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) else {
        eprintln!("error: failed to bind 127.0.0.1:{port}");
        return ExitCode::from(1);
    };
    let Ok(addr) = listener.local_addr() else {
        return ExitCode::from(1);
    };
    let _ = listener.set_nonblocking(true);
    let bound_port = addr.port();
    let token = generate_auth_token();

    println!("{}", json!({"port": bound_port, "token": token}));
    let _ = io::stdout().flush();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_stdin = Arc::clone(&stop);
    thread::spawn(move || {
        let mut sink = [0u8; 64];
        loop {
            match io::stdin().read(&mut sink) {
                Ok(0) | Err(_) => {
                    stop_stdin.store(true, Ordering::Relaxed);
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let mut last_active = Instant::now();
    let max_idle = Duration::from_secs(idle_timeout_secs.max(1));
    while !stop.load(Ordering::Relaxed) && last_active.elapsed() < max_idle {
        match listener.accept() {
            Ok((stream, _)) => {
                last_active = Instant::now();
                handle_cockpit_conn(stream, bound_port, &token, workspace, state_dir);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    ExitCode::SUCCESS
}

fn build_blind_pack(
    rule_file: &Path,
    tasks_json: &Path,
    pack_dir: &Path,
    min_tasks: usize,
) -> Result<Value, String> {
    if min_tasks < 1 {
        return Err("min_tasks must be >= 1".to_string());
    }
    if fs::symlink_metadata(rule_file).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("Refusing symlink rule_file".to_string());
    }
    let rule_raw = fs::read_to_string(rule_file).map_err(|e| e.to_string())?;
    let rule_text = rule_raw.trim();
    if rule_text.is_empty() {
        return Err("Rule file is empty".to_string());
    }
    let rule_sha = sha256_hex(rule_text.as_bytes());
    let tasks_raw = fs::read_to_string(tasks_json).map_err(|e| e.to_string())?;
    let tasks_val: Value = serde_json::from_str(&tasks_raw).map_err(|e| e.to_string())?;
    let tasks_arr = tasks_val
        .as_array()
        .ok_or_else(|| "tasks_json must be a JSON array".to_string())?;
    if tasks_arr.len() < min_tasks {
        return Err(format!("Need at least {min_tasks} tasks"));
    }

    fs::create_dir_all(pack_dir).map_err(|e| e.to_string())?;
    let mut ak_tasks = serde_json::Map::new();
    let mut arms = Vec::new();
    let mut judge_items = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for t in tasks_arr {
        let tid = t
            .get("task_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let tprompt = t
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if tid.is_empty() || !seen_ids.insert(tid.clone()) {
            return Err(format!("Invalid or duplicate task_id: {tid}"));
        }
        let criteria: Vec<String> = t
            .get("criteria")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let mut h = Sha256::new();
        h.update(format!("{rule_sha}:{tid}").as_bytes());
        let flip = h.finalize()[0] % 2 == 0;
        let (r1_a, r1_b) = if flip {
            ("with_rule", "without_rule")
        } else {
            ("without_rule", "with_rule")
        };
        ak_tasks.insert(
            tid.clone(),
            json!({
                "1": {"A": r1_a, "B": r1_b},
                "2": {"A": r1_b, "B": r1_a},
            }),
        );
        arms.push(json!({
            "task_id": tid,
            "arm_with_rule_prompt": format!("Guidance:\n{rule_text}\n\nTask:\n{tprompt}"),
            "arm_without_rule_prompt": format!("Task:\n{tprompt}"),
        }));
        let crit_line = if criteria.is_empty() {
            String::new()
        } else {
            format!("Criteria: {}\n", criteria.join("; "))
        };
        for rnd in [1i64, 2i64] {
            judge_items.push(json!({
                "task_id": tid,
                "round": rnd,
                "label_a": "Response_A",
                "label_b": "Response_B",
                "task_prompt": tprompt,
                "criteria": criteria,
                "judge_prompt_template": format!("Task: {tprompt}\n{crit_line}{JUDGE_FRAME}"),
            }));
        }
    }

    let blind_pack = json!({
        "schema_version": "1.0",
        "task_count": tasks_arr.len(),
        "judge_instructions": "Evaluate Response_A and Response_B independently. Select the more accurate response or TIE.",
        "judge_items": judge_items,
    });

    // Zero-exam-trace self-check
    let mut check_blob = format!(
        "{}\n{}",
        JUDGE_FRAME,
        blind_pack["judge_instructions"].as_str().unwrap_or("")
    )
    .to_ascii_lowercase();
    if let Some(items) = blind_pack["judge_items"].as_array() {
        for it in items {
            check_blob.push('\n');
            check_blob.push_str(
                &it["label_a"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase(),
            );
            check_blob.push('\n');
            check_blob.push_str(
                &it["label_b"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase(),
            );
        }
    }
    for leak in EXAM_LEAK_TOKENS {
        if check_blob.contains(leak) {
            return Err(format!("Zero-exam-trace violation: {leak}"));
        }
    }

    let answer_key = json!({
        "schema_version": "1.0",
        "rule_sha256": rule_sha,
        "min_tasks": min_tasks,
        "tasks": Value::Object(ak_tasks),
    });
    let exec_arms = json!({
        "schema_version": "1.0",
        "rule_sha256": rule_sha,
        "arms": arms,
    });

    atomic_write_0600(
        &pack_dir.join("blind_pack.json"),
        serde_json::to_string_pretty(&blind_pack)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    atomic_write_0600(
        &pack_dir.join("answer_key.json"),
        serde_json::to_string_pretty(&answer_key)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    atomic_write_0600(
        &pack_dir.join("execution_arms.json"),
        serde_json::to_string_pretty(&exec_arms)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )
    .map_err(|e| e.to_string())?;

    Ok(json!({
        "ok": true,
        "schema_version": "1.0",
        "mode": "pack_generated",
        "task_count": tasks_arr.len(),
        "zero_exam_trace_verified": true,
    }))
}

fn score_judgments(
    pack_dir: &Path,
    judgments_path: &Path,
    min_tasks: usize,
) -> Result<Value, String> {
    let ak_raw = fs::read_to_string(pack_dir.join("answer_key.json")).map_err(|e| e.to_string())?;
    let j_raw = fs::read_to_string(judgments_path).map_err(|e| e.to_string())?;
    let ak: Value = serde_json::from_str(&ak_raw).map_err(|e| e.to_string())?;
    let raw_j: Value = serde_json::from_str(&j_raw).map_err(|e| e.to_string())?;

    let ak_tasks = ak
        .get("tasks")
        .and_then(Value::as_object)
        .ok_or_else(|| "Missing tasks object in answer_key.json".to_string())?;
    if ak_tasks.is_empty() {
        return Err("Empty tasks in answer_key.json".to_string());
    }
    let key_min_tasks = ak
        .get("min_tasks")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(min_tasks);
    if key_min_tasks < 1 {
        return Err("Invalid min_tasks".to_string());
    }

    for (tid, rounds) in ak_tasks {
        let r1a = rounds.pointer("/1/A").and_then(Value::as_str);
        let r1b = rounds.pointer("/1/B").and_then(Value::as_str);
        let r2a = rounds.pointer("/2/A").and_then(Value::as_str);
        let r2b = rounds.pointer("/2/B").and_then(Value::as_str);
        let valid = matches!(
            (r1a, r1b, r2a, r2b),
            (
                Some("with_rule"),
                Some("without_rule"),
                Some("without_rule"),
                Some("with_rule")
            ) | (
                Some("without_rule"),
                Some("with_rule"),
                Some("with_rule"),
                Some("without_rule")
            )
        );
        if !valid {
            return Err(format!("Invalid answer key rounds for {tid}"));
        }
    }

    let j_list = raw_j
        .get("judgments")
        .and_then(Value::as_array)
        .or_else(|| raw_j.as_array())
        .ok_or_else(|| "Malformed judgments list".to_string())?;

    let mut seen: BTreeMap<(String, u64), String> = BTreeMap::new();
    for (idx, row) in j_list.iter().enumerate() {
        let tid = row
            .get("task_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let rnd = row.get("round").and_then(Value::as_u64).unwrap_or(0);
        let winner = row
            .get("winner")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if !ak_tasks.contains_key(&tid)
            || !matches!(rnd, 1 | 2)
            || !matches!(winner.as_str(), "A" | "B" | "TIE")
        {
            return Err(format!("Invalid judgment row #{idx}"));
        }
        if seen.insert((tid.clone(), rnd), winner).is_some() {
            return Err(format!("Duplicate judgment for ({tid}, {rnd})"));
        }
    }

    let mut w_wins = 0usize;
    let mut wo_wins = 0usize;
    let mut ties = 0usize;
    let mut biased = 0usize;
    let mut per_task = Vec::new();

    let mut sorted_tids: Vec<&String> = ak_tasks.keys().collect();
    sorted_tids.sort();
    for tid in sorted_tids {
        let Some(s1) = seen.get(&(tid.clone(), 1)) else {
            return Err(format!("Missing round 1 for {tid}"));
        };
        let Some(s2) = seen.get(&(tid.clone(), 2)) else {
            return Err(format!("Missing round 2 for {tid}"));
        };
        let w1 = if s1 == "TIE" {
            "TIE"
        } else {
            ak_tasks[tid]
                .pointer(&format!("/1/{s1}"))
                .and_then(Value::as_str)
                .unwrap_or("TIE")
        };
        let w2 = if s2 == "TIE" {
            "TIE"
        } else {
            ak_tasks[tid]
                .pointer(&format!("/2/{s2}"))
                .and_then(Value::as_str)
                .unwrap_or("TIE")
        };
        let outcome = if w1 == "with_rule" && w2 == "with_rule" {
            w_wins += 1;
            "WITH_RULE_WIN"
        } else if w1 == "without_rule" && w2 == "without_rule" {
            wo_wins += 1;
            "WITHOUT_RULE_WIN"
        } else if w1 == "TIE" && w2 == "TIE" {
            ties += 1;
            "CONSISTENT_TIE"
        } else {
            biased += 1;
            "POSITION_BIASED"
        };
        per_task.push(json!({
            "task_id": tid,
            "round_1": w1,
            "round_2": w2,
            "outcome": outcome,
        }));
    }

    let total = per_task.len();
    let keep_floor = if key_min_tasks == 1 { 1 } else { 2 };
    let verdict = if w_wins > wo_wins && w_wins >= keep_floor {
        "KEEP"
    } else if total >= 3 && wo_wins == total {
        "DROP_CANDIDATE"
    } else {
        "INCONCLUSIVE"
    };

    Ok(json!({
        "ok": true,
        "schema_version": "1.0",
        "mode": "scored",
        "verdict": verdict,
        "total_tasks": total,
        "with_rule_wins": w_wins,
        "without_rule_wins": wo_wins,
        "consistent_ties": ties,
        "position_biased": biased,
        "tasks": per_task,
    }))
}

fn iter_non_fenced_lines(text: &str) -> Vec<(usize, String)> {
    static FENCE_RE: OnceLock<Regex> = OnceLock::new();
    let fence_re =
        FENCE_RE.get_or_init(|| Regex::new(r"^[ ]{0,3}(`{3,}|~{3,})").expect("fence regex"));
    let mut out = Vec::new();
    let mut in_fence = false;
    let mut fchar = '\0';
    let mut flen = 0usize;
    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        if let Some(cap) = fence_re.captures(line) {
            let mk = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let ch = mk.chars().next().unwrap_or('`');
            if !in_fence {
                in_fence = true;
                fchar = ch;
                flen = mk.len();
            } else if ch == fchar && mk.len() >= flen && line.trim() == mk {
                in_fence = false;
            }
            continue;
        }
        if !in_fence {
            out.push((lineno, line.to_string()));
        }
    }
    out
}

fn has_explicit_tradeoff(item: &str) -> bool {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static STRIP_RE: OnceLock<Regex> = OnceLock::new();
    let re1 = RE1.get_or_init(|| {
        Regex::new(r"(?i)^(.+?)\s+(?:over|rather\s+than|instead\s+of|versus|vs\.?)\s+(.+)$")
            .expect("tradeoff re1")
    });
    let re2 = RE2.get_or_init(|| Regex::new(r"(?i)^(.+?)\s*[;,]\s*not\s+(.+)$").expect("re2"));
    let strip_re = STRIP_RE
        .get_or_init(|| Regex::new(r#"[\*_`~"'.,:;!?()\[\]\-]+"#).expect("strip punctuation"));

    let pair = re1
        .captures(item)
        .or_else(|| re2.captures(item))
        .and_then(|c| {
            Some((
                c.get(1)?.as_str().to_string(),
                c.get(2)?.as_str().to_string(),
            ))
        });
    let Some((l, r)) = pair else {
        return false;
    };
    !strip_re.replace_all(&l, "").trim().is_empty()
        && !strip_re.replace_all(&r, "").trim().is_empty()
}

fn is_placeholder_value(val: &str) -> bool {
    static TOK_RE: OnceLock<Regex> = OnceLock::new();
    let tok_re =
        TOK_RE.get_or_init(|| Regex::new(r"(?i)\b(?:TBD|TODO|N/A)\b").expect("placeholder re"));
    let cleaned = val.trim().trim_matches(['*', '_', '`']).trim();
    let low = cleaned.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "" | "tbd" | "todo" | "n/a" | "na" | "none" | "-" | "?" | "null" | "..."
    ) || tok_re.is_match(cleaned)
}

fn check_file_budget(
    path: &Path,
    max_lines: usize,
    max_bytes: usize,
    violations: &mut Vec<Value>,
) -> Option<String> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        violations.push(json!({"file": path.display().to_string(), "line": 0, "reason": "symlink_refused"}));
        return None;
    }
    let Ok(raw) = fs::read(path) else {
        violations.push(json!({"file": path.display().to_string(), "line": 0, "reason": "file_missing"}));
        return None;
    };
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        violations.push(json!({"file": path.display().to_string(), "line": 0, "reason": "file_empty"}));
        return None;
    }
    if raw.len() > max_bytes {
        violations.push(json!({"file": path.display().to_string(), "line": 0, "reason": "exceeds_max_bytes"}));
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    if text.lines().count() > max_lines {
        violations.push(json!({"file": path.display().to_string(), "line": 0, "reason": "exceeds_max_lines"}));
    }
    Some(text)
}

fn validate_principles_goals(
    workspace: &Path,
    max_bytes: usize,
    max_lines: usize,
) -> (Value, u8) {
    static ITEM_RE: OnceLock<Regex> = OnceLock::new();
    static HDR_RE: OnceLock<Regex> = OnceLock::new();
    static FIELD_RE: OnceLock<Regex> = OnceLock::new();
    let item_re = ITEM_RE.get_or_init(|| {
        Regex::new(r"^[ \t]*(?:[-*+]|\d+[.)])\s+(.+?)\s*$").expect("item regex")
    });
    let hdr_re =
        HDR_RE.get_or_init(|| Regex::new(r"^[ ]{0,3}##\s+(.+?)\s*$").expect("hdr regex"));
    let field_re = FIELD_RE.get_or_init(|| {
        Regex::new(r"(?i)^[ \t]*(?:[-*+]\s+)?(?:\*\*|__)?(Baseline|Target|Metric|Verification|Guardrail)(?:\*\*|__)?\s*:\s*(.*?)\s*$")
            .expect("field regex")
    });

    let p_path = workspace.join("PRINCIPLES.md");
    let g_path = workspace.join("GOALS.md");
    let mut violations: Vec<Value> = Vec::new();
    let p_text = check_file_budget(&p_path, max_lines, max_bytes, &mut violations);
    let g_text = check_file_budget(&g_path, max_lines, max_bytes, &mut violations);

    let mut principle_count = 0usize;
    if let Some(ref pt) = p_text {
        for (ln, line) in iter_non_fenced_lines(pt) {
            if let Some(cap) = item_re.captures(&line) {
                principle_count += 1;
                let item_txt = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                if !has_explicit_tradeoff(item_txt) {
                    violations.push(json!({
                        "file": p_path.display().to_string(),
                        "line": ln,
                        "reason": "missing_explicit_tradeoff",
                    }));
                }
            }
        }
        if principle_count == 0 {
            violations.push(json!({
                "file": p_path.display().to_string(),
                "line": 1,
                "reason": "no_principles_found",
            }));
        }
    }

    let mut goal_count = 0usize;
    if let Some(ref gt) = g_text {
        let mut sections: Vec<(usize, Vec<(usize, String)>)> = Vec::new();
        for (ln, line) in iter_non_fenced_lines(gt) {
            if hdr_re.is_match(&line) {
                sections.push((ln, Vec::new()));
            } else if let Some(last) = sections.last_mut() {
                last.1.push((ln, line));
            }
        }
        goal_count = sections.len();
        if goal_count == 0 {
            violations.push(json!({
                "file": g_path.display().to_string(),
                "line": 1,
                "reason": "no_goals_found",
            }));
        }
        for (hdr_ln, body) in sections {
            let mut fields: BTreeMap<String, (usize, String)> = BTreeMap::new();
            for (bln, bline) in body {
                if let Some(cap) = field_re.captures(&bline) {
                    let raw_k = cap
                        .get(1)
                        .map(|m| m.as_str().to_ascii_lowercase())
                        .unwrap_or_default();
                    let k = if raw_k == "verification" {
                        "metric".to_string()
                    } else {
                        raw_k
                    };
                    let v = cap
                        .get(2)
                        .map(|m| m.as_str().trim().to_string())
                        .unwrap_or_default();
                    fields.insert(k, (bln, v));
                }
            }
            for req in ["baseline", "target", "metric", "guardrail"] {
                match fields.get(req) {
                    None => violations.push(json!({
                        "file": g_path.display().to_string(),
                        "line": hdr_ln,
                        "reason": format!("missing_goal_{req}"),
                    })),
                    Some((fln, fval)) if is_placeholder_value(fval) => violations.push(json!({
                        "file": g_path.display().to_string(),
                        "line": *fln,
                        "reason": format!("placeholder_goal_{req}"),
                    })),
                    _ => {}
                }
            }
        }
    }

    let ok = violations.is_empty();
    let doc = json!({
        "ok": ok,
        "schema_version": "1.0",
        "principle_count": principle_count,
        "goal_count": goal_count,
        "violation_count": violations.len(),
        "violations": violations,
    });
    (doc, if ok { 0 } else { 2 })
}
