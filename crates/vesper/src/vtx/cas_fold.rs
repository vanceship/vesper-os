//! `O(1)`-memory unified CAS stream capture (`<state_dir>/blobs/sha256/<2hex>/<64hex>`),
//! two-priority mid-log causal fault/warning anchor folder (`<= 2.4 KB`), and `< 2 ms` verified recall.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vesper_core::cas::{sha256_hex, validate_sha256_digest};
use vesper_core::db::StateDb;
use vesper_core::fs_safe::{ensure_no_symlink_components, ensure_secure_dir, read_bytes_nofollow};
use vesper_core::CoreError;

use crate::vtx::sbpl::CausalDenial;

pub const DEFAULT_VTX_THRESHOLD_BYTES: usize = 4096;
pub const DEFAULT_VTX_THRESHOLD_LINES: usize = 80;
pub const MAX_RECEIPT_BYTES: usize = 2400; // Strictly <= 2.4 KB

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnchorWindow {
    pub anchor_line: usize,
    pub tier: u8,
    pub lines: Vec<(usize, String)>,
}

pub struct StreamLogCapture {
    blob_tmp_path: PathBuf,
    blob_file: File,
    hasher: Sha256,
    small_cap_bytes: usize,
    pub total_bytes: usize,
    pub total_lines: usize,
    pub saw_nul: bool,

    partial_stdout: Vec<u8>,
    partial_stderr: Vec<u8>,

    // Exact small-output buffers (populated while total_bytes <= small_cap_bytes)
    pub small_stdout: Vec<u8>,
    pub small_stderr: Vec<u8>,
    small_overflowed: bool,

    // Consecutive duplicate collapsing state
    last_line_text: Option<String>,
    last_line_num: usize,
    dup_count: usize,

    // Head 12, sliding pre-context 5, Tail 12
    pub head_lines: Vec<(usize, String)>,
    pre_ring: VecDeque<(usize, String)>,
    pub tail_lines: VecDeque<(usize, String)>,

    // Two-priority bounded fault-anchor queues (O(1) memory)
    pub hard_anchors: Vec<AnchorWindow>,
    active_hard_post: usize,
    pub warn_anchors: Vec<AnchorWindow>,
    active_warn_post: usize,

    // Fast EPERM detection without holding full log in RAM
    pub saw_eperm: bool,
    pub recent_err_snippet: String,
}

impl StreamLogCapture {
    pub fn new(state_dir: &Path, tx_id: &str, small_cap_bytes: usize) -> Result<Self, String> {
        ensure_no_symlink_components(state_dir).map_err(|e| e.to_string())?;
        let runtime_dir = state_dir.join("vtx").join("runtime");
        ensure_secure_dir(&runtime_dir).map_err(|e| format!("mkdir vtx/runtime: {e}"))?;
        let tmp_path = runtime_dir.join(format!(".tmp_blob_{}_{}.log", tx_id, std::process::id()));
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        let f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create tmp blob: {e}"))?;
        Ok(Self {
            blob_tmp_path: tmp_path,
            blob_file: f,
            hasher: Sha256::new(),
            small_cap_bytes,
            total_bytes: 0,
            total_lines: 0,
            saw_nul: false,
            partial_stdout: Vec::with_capacity(1024),
            partial_stderr: Vec::with_capacity(1024),
            small_stdout: Vec::new(),
            small_stderr: Vec::new(),
            small_overflowed: false,
            last_line_text: None,
            last_line_num: 0,
            dup_count: 0,
            head_lines: Vec::with_capacity(12),
            pre_ring: VecDeque::with_capacity(6),
            tail_lines: VecDeque::with_capacity(13),
            hard_anchors: Vec::new(),
            active_hard_post: 0,
            warn_anchors: Vec::new(),
            active_warn_post: 0,
            saw_eperm: false,
            recent_err_snippet: String::new(),
        })
    }

    pub fn push_chunk(&mut self, chunk: &[u8], is_stderr: bool) -> Result<(), String> {
        if chunk.is_empty() {
            return Ok(());
        }
        if chunk.contains(&0) {
            self.saw_nul = true;
        }
        if !self.small_overflowed {
            if self.small_stdout.len() + self.small_stderr.len() + chunk.len() <= self.small_cap_bytes
            {
                if is_stderr {
                    self.small_stderr.extend_from_slice(chunk);
                } else {
                    self.small_stdout.extend_from_slice(chunk);
                }
            } else {
                self.small_overflowed = true;
                self.small_stdout.clear();
                self.small_stderr.clear();
            }
        }

        // Buffer per-stream until newline (or 16 KB cap) so concurrent stdout/stderr never tear lines.
        let mut completed_lines: Vec<Vec<u8>> = Vec::new();
        {
            let buf = if is_stderr {
                &mut self.partial_stderr
            } else {
                &mut self.partial_stdout
            };
            for &b in chunk {
                buf.push(b);
                if b == b'\n' || buf.len() >= 16384 {
                    completed_lines.push(std::mem::take(buf));
                }
            }
        }

        for raw_piece in completed_lines {
            self.commit_raw_piece(&raw_piece)?;
        }
        Ok(())
    }

    fn commit_raw_piece(&mut self, piece: &[u8]) -> Result<(), String> {
        if piece.is_empty() {
            return Ok(());
        }
        self.blob_file
            .write_all(piece)
            .map_err(|e| format!("write blob: {e}"))?;
        self.hasher.update(piece);
        self.total_bytes += piece.len();

        let line_slice = if piece.last() == Some(&b'\n') {
            &piece[..piece.len() - 1]
        } else {
            piece
        };
        self.process_raw_line(line_slice);
        Ok(())
    }

    fn process_raw_line(&mut self, raw: &[u8]) {
        self.total_lines += 1;
        let lineno = self.total_lines;
        let mut line = String::from_utf8_lossy(raw)
            .trim_end_matches('\r')
            .to_string();
        if line.len() > 220 {
            let mut cut = 217;
            while !line.is_char_boundary(cut) && cut > 0 {
                cut -= 1;
            }
            line.truncate(cut);
            line.push_str("...");
        }

        if line.contains("Operation not permitted")
            || line.contains("PermissionError")
            || line.contains("EPERM")
            || line.contains("Errno 1]")
        {
            self.saw_eperm = true;
            if self.recent_err_snippet.len() < 512 {
                self.recent_err_snippet.push_str(&line);
                self.recent_err_snippet.push('\n');
            }
        }

        // Consecutive duplicate noise collapsing (`[xN]`)
        if let Some(prev) = &self.last_line_text {
            if *prev == line {
                self.dup_count += 1;
                let collapsed = format!("{} [x{}]", prev, self.dup_count + 1);
                self.update_last_collapsed(self.last_line_num, &collapsed);
                return;
            }
        }
        self.last_line_text = Some(line.clone());
        self.last_line_num = lineno;
        self.dup_count = 0;

        if self.head_lines.len() < 12 {
            self.head_lines.push((lineno, line.clone()));
        }

        if self.active_hard_post > 0 {
            if let Some(win) = self.hard_anchors.last_mut() {
                if win.lines.last().map(|(ln, _)| *ln) != Some(lineno) {
                    win.lines.push((lineno, line.clone()));
                }
            }
            self.active_hard_post -= 1;
        }
        if self.active_warn_post > 0 {
            if let Some(win) = self.warn_anchors.last_mut() {
                if win.lines.last().map(|(ln, _)| *ln) != Some(lineno) {
                    win.lines.push((lineno, line.clone()));
                }
            }
            self.active_warn_post -= 1;
        }

        let prio = classify_fault_anchor(&line);
        if prio == 1 {
            if let Some(last_win) = self.hard_anchors.last_mut() {
                if lineno <= last_win.anchor_line + 12 {
                    if last_win.lines.last().map(|(ln, _)| *ln) != Some(lineno) {
                        last_win.lines.push((lineno, line.clone()));
                    }
                    last_win.anchor_line = lineno;
                    self.active_hard_post = 5;
                } else if self.hard_anchors.len() < 4 {
                    let mut lines: Vec<(usize, String)> = self.pre_ring.iter().cloned().collect();
                    lines.push((lineno, line.clone()));
                    self.hard_anchors.push(AnchorWindow {
                        anchor_line: lineno,
                        tier: 1,
                        lines,
                    });
                    self.active_hard_post = 5;
                }
            } else {
                let mut lines: Vec<(usize, String)> = self.pre_ring.iter().cloned().collect();
                lines.push((lineno, line.clone()));
                self.hard_anchors.push(AnchorWindow {
                    anchor_line: lineno,
                    tier: 1,
                    lines,
                });
                self.active_hard_post = 5;
            }
        } else if prio == 2 && self.warn_anchors.len() < 3 {
            if let Some(last_win) = self.warn_anchors.last_mut() {
                if lineno <= last_win.anchor_line + 8 {
                    if last_win.lines.last().map(|(ln, _)| *ln) != Some(lineno) {
                        last_win.lines.push((lineno, line.clone()));
                    }
                    last_win.anchor_line = lineno;
                    self.active_warn_post = 5;
                } else {
                    let mut lines: Vec<(usize, String)> = self.pre_ring.iter().cloned().collect();
                    lines.push((lineno, line.clone()));
                    self.warn_anchors.push(AnchorWindow {
                        anchor_line: lineno,
                        tier: 2,
                        lines,
                    });
                    self.active_warn_post = 5;
                }
            } else {
                let mut lines: Vec<(usize, String)> = self.pre_ring.iter().cloned().collect();
                lines.push((lineno, line.clone()));
                self.warn_anchors.push(AnchorWindow {
                    anchor_line: lineno,
                    tier: 2,
                    lines,
                });
                self.active_warn_post = 5;
            }
        }

        if self.pre_ring.len() == 5 {
            self.pre_ring.pop_front();
        }
        self.pre_ring.push_back((lineno, line.clone()));

        if self.tail_lines.len() == 12 {
            self.tail_lines.pop_front();
        }
        self.tail_lines.push_back((lineno, line));
    }

    fn update_last_collapsed(&mut self, lineno: usize, collapsed: &str) {
        if let Some((ln, txt)) = self.head_lines.last_mut() {
            if *ln == lineno {
                *txt = collapsed.to_string();
            }
        }
        if let Some((ln, txt)) = self.pre_ring.back_mut() {
            if *ln == lineno {
                *txt = collapsed.to_string();
            }
        }
        if let Some((ln, txt)) = self.tail_lines.back_mut() {
            if *ln == lineno {
                *txt = collapsed.to_string();
            }
        }
    }

    /// Finalizes the stream into unified VesperOS CAS (`<state_dir>/blobs/sha256/<2hex>/<64hex>`).
    pub fn finalize(mut self, state_dir: &Path) -> Result<(String, PathBuf), String> {
        if !self.partial_stdout.is_empty() {
            let mut rem = std::mem::take(&mut self.partial_stdout);
            if !self.partial_stderr.is_empty() && !rem.ends_with(b"\n") {
                rem.push(b'\n');
            }
            self.commit_raw_piece(&rem)?;
        }
        if !self.partial_stderr.is_empty() {
            let rem = std::mem::take(&mut self.partial_stderr);
            self.commit_raw_piece(&rem)?;
        }

        self.blob_file
            .flush()
            .map_err(|e| format!("flush blob: {e}"))?;
        let _ = self.blob_file.sync_all();
        drop(self.blob_file);

        let sha = hex::encode(self.hasher.finalize());
        let blobs_root = state_dir.join("blobs").join("sha256");
        let shard_dir = blobs_root.join(&sha[..2]);
        ensure_secure_dir(&blobs_root).map_err(|e| format!("mkdir blobs/sha256: {e}"))?;
        ensure_secure_dir(&shard_dir).map_err(|e| format!("mkdir shard: {e}"))?;
        let final_path = shard_dir.join(&sha);
        ensure_no_symlink_components(&final_path).map_err(|e| e.to_string())?;

        if final_path.is_file() {
            let _ = fs::remove_file(&self.blob_tmp_path);
        } else {
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&self.blob_tmp_path, fs::Permissions::from_mode(0o600));
            }
            fs::rename(&self.blob_tmp_path, &final_path)
                .map_err(|e| format!("rename blob to CAS: {e}"))?;
        }
        Ok((sha, final_path))
    }
}

/// Priority 1: Definitive runtime/compile/test/HTTP/DB/panic faults (never evicted by compiler `warning:`).
/// Priority 2: High-risk `exit 0` warnings (`DROP COLUMN`, `DROP TABLE`, `DATA_LOSS`, `CHECKSUM_MISMATCH`, `QUARANTINE`).
pub fn classify_fault_anchor(line: &str) -> u8 {
    const TIER2: &[&str] = &[
        "DROP COLUMN",
        "DROP TABLE",
        "DATA_LOSS",
        "DATA LOSS",
        "CHECKSUM_MISMATCH",
        "QUARANTINE",
        "CRITICAL WARNING",
        "CRITICAL_WARNING",
        "[WARN:CRITICAL]",
        "DESTRUCTIVE",
        "SECURITY WARNING",
        "BREAKING_CHANGE",
    ];
    let has_tier2 = TIER2.iter().any(|pat| line.contains(pat));

    let trimmed = line.trim_start();
    if trimmed.starts_with("warning:") && !has_tier2 && !trimmed.contains("CRITICAL") {
        return 0;
    }

    const TIER1: &[&str] = &[
        "Traceback (most recent call last)",
        "AssertionError",
        "error[E",
        "error: ",
        "FAILED ",
        " FAILED",
        "PANIC",
        "panicked at",
        "FATAL",
        "SQLSTATE",
        "HTTP 429",
        "429 Too Many Requests",
        "Retry-After",
        "ERROR:",
        "[ERROR]",
        "CRITICAL:",
        "[CRITICAL]",
        "Segmentation fault",
        "AddressSanitizer",
        "MigrationError",
        "SyntaxError:",
        "TypeError:",
        "ValueError:",
        "KeyError:",
        "RuntimeError:",
        "ZeroDivisionError:",
        "PermissionError",
        "Operation not permitted",
        "DEADLOCK",
        "ConnectionRefusedError",
    ];
    if TIER1.iter().any(|pat| line.contains(pat)) {
        return 1;
    }
    if has_tier2 {
        return 2;
    }
    0
}

pub struct ReceiptParams<'a> {
    pub tx_id: &'a str,
    pub tier: &'a str,
    pub status: &'a str,
    pub cap_backend: &'a str,
    pub exit_code: i32,
    pub elapsed_ms: f64,
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub log_bytes: usize,
    pub total_lines: usize,
    pub log_sha256: &'a str,
    pub causal_denial: Option<&'a CausalDenial>,
    pub head_lines: &'a [(usize, String)],
    pub hard_anchors: &'a [AnchorWindow],
    pub warn_anchors: &'a [AnchorWindow],
    pub tail_lines: &'a VecDeque<(usize, String)>,
}

/// Renders the deterministic 4-slot Causal Receipt strictly `<= 2,400 bytes` (`<= 2.4 KB`).
pub fn render_causal_receipt(p: &ReceiptParams<'_>) -> String {
    let header = format!(
        "[VTX_RECEIPT] tx={} tier={} status={} cap={} exit={} elapsed_ms={:.2} delta=+{}/~{}/-{} bytes={} lines={} sha256={}\n",
        p.tx_id,
        p.tier,
        p.status,
        p.cap_backend,
        p.exit_code,
        p.elapsed_ms,
        p.added,
        p.modified,
        p.deleted,
        p.log_bytes,
        p.total_lines,
        p.log_sha256
    );

    let deny_block = if let Some(d) = p.causal_denial {
        format!("{}\n", d.format_line())
    } else {
        String::new()
    };

    // Tier-1 hard anchors always take priority ahead of Tier-2 warning anchors.
    let mut selected_anchors: Vec<&AnchorWindow> = Vec::new();
    for w in p.hard_anchors {
        selected_anchors.push(w);
    }
    for w in p.warn_anchors {
        selected_anchors.push(w);
    }

    let (recall_start, recall_end) = if let Some(first) = selected_anchors.first() {
        let s = first.lines.first().map(|(l, _)| *l).unwrap_or(1);
        let e = first.lines.last().map(|(l, _)| *l).unwrap_or(s + 10);
        (s, e)
    } else {
        (1, p.total_lines.min(40).max(1))
    };

    let footer = format!(
        "[VTX_RECALL] vesper tx read {} --lines {}:{} | vesper tx read {} --grep <PAT> | vesper tx read {} --verify\n",
        p.tx_id, recall_start, recall_end, p.tx_id, p.tx_id
    );

    let reserved = header.len() + deny_block.len() + footer.len() + 64;
    let body_budget = MAX_RECEIPT_BYTES.saturating_sub(reserved);

    let anchor_budget = (body_budget * 54) / 100;
    let head_budget = (body_budget * 23) / 100;
    let tail_budget = body_budget.saturating_sub(anchor_budget + head_budget);

    let mut anchor_sec = String::new();
    if !selected_anchors.is_empty() {
        anchor_sec.push_str("--- [CAUSAL_FAULT_ANCHOR] ---\n");
        for win in &selected_anchors {
            for (ln, txt) in &win.lines {
                let entry = format!("L{}: {}\n", ln, truncate_str(txt, 140));
                if anchor_sec.len() + entry.len() > anchor_budget {
                    break;
                }
                anchor_sec.push_str(&entry);
            }
        }
    }

    let unused_anchor = anchor_budget.saturating_sub(anchor_sec.len());
    let eff_head_budget = head_budget + unused_anchor / 2;
    let eff_tail_budget = tail_budget + unused_anchor / 2;

    let mut head_sec = String::from("--- [HEAD] ---\n");
    for (ln, txt) in p.head_lines.iter().take(12) {
        let entry = format!("L{}: {}\n", ln, truncate_str(txt, 110));
        if head_sec.len() + entry.len() > eff_head_budget {
            break;
        }
        head_sec.push_str(&entry);
    }

    let mut tail_sec = String::from("--- [TAIL] ---\n");
    let last_head_ln = p.head_lines.last().map(|(l, _)| *l).unwrap_or(0);
    for (ln, txt) in p.tail_lines.iter() {
        if *ln <= last_head_ln {
            continue;
        }
        let entry = format!("L{}: {}\n", ln, truncate_str(txt, 110));
        if tail_sec.len() + entry.len() > eff_tail_budget {
            break;
        }
        tail_sec.push_str(&entry);
    }

    let mut out = String::with_capacity(MAX_RECEIPT_BYTES);
    out.push_str(&header);
    out.push_str(&deny_block);
    out.push_str(&head_sec);
    if !anchor_sec.is_empty() {
        out.push_str(&anchor_sec);
    }
    out.push_str(&tail_sec);
    out.push_str(&footer);

    if out.len() > MAX_RECEIPT_BYTES {
        let mut cut = MAX_RECEIPT_BYTES - 4;
        while !out.is_char_boundary(cut) && cut > 0 {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("...\n");
    }
    out
}

fn truncate_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    &s[..end]
}

pub struct RecallResult {
    pub stdout_bytes: Vec<u8>,
    pub sha256_verified: bool,
    pub raw_bytes: usize,
    pub raw_lines: usize,
    pub mode: &'static str,
    pub truncated: bool,
}

/// Sub-2ms unified CAS blob recall (`--lines START:END`, `--grep PAT`, `--max-bytes B`, `--verify`).
pub fn recall_unified_cas_blob(
    state_dir: &Path,
    expected_sha256: &str,
    lines_range: Option<(usize, usize)>,
    grep_pat: Option<&str>,
    max_bytes: usize,
    verify: bool,
) -> Result<RecallResult, String> {
    ensure_no_symlink_components(state_dir).map_err(|e| e.to_string())?;
    validate_sha256_digest(expected_sha256).map_err(|e| e.to_string())?;

    if verify {
        let sqlite_path = state_dir.join("state.sqlite");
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
                .verify_page_digest_readonly(expected_sha256, true)
                .map_err(|e| {
                    format!("[VESPER INTEGRITY ERROR] Corrupt SQLite state database: {e}")
                })?;
            if let Some((rec_sha, _)) = row {
                if rec_sha != expected_sha256 {
                    return Err(format!(
                        "[VESPER INTEGRITY ERROR] SQLite SHA-256 mismatch for {expected_sha256}"
                    ));
                }
            }
        }
    }

    let blob_path = state_dir
        .join("blobs")
        .join("sha256")
        .join(&expected_sha256[..2])
        .join(expected_sha256);
    ensure_no_symlink_components(&blob_path).map_err(|e| e.to_string())?;
    if !blob_path.is_file() {
        return Err(format!(
            "[VESPER INTEGRITY ERROR] CAS blob missing in {}: {}",
            state_dir.display(),
            expected_sha256
        ));
    }

    let raw_data = read_bytes_nofollow(&blob_path).map_err(|e| e.to_string())?;
    if verify {
        let actual = sha256_hex(&raw_data);
        if actual != expected_sha256 {
            return Err(CoreError::IntegrityMismatch {
                expected: expected_sha256.to_string(),
                actual,
            }
            .to_string());
        }
    }

    let raw_len = raw_data.len();
    let raw_lines = if raw_data.is_empty() {
        0
    } else {
        let nl = raw_data.iter().filter(|&&b| b == b'\n').count();
        if raw_data.ends_with(b"\n") {
            nl
        } else {
            nl + 1
        }
    };

    let mode = if lines_range.is_some() {
        "lines"
    } else if grep_pat.is_some() {
        "grep"
    } else {
        "raw"
    };

    let mut out: Vec<u8> = Vec::new();
    if lines_range.is_none() && grep_pat.is_none() {
        out = raw_data;
    } else {
        let compiled_rx = if let Some(pat) = grep_pat {
            Some(
                RegexBuilder::new(pat)
                    .case_insensitive(true)
                    .build()
                    .or_else(|_| {
                        RegexBuilder::new(&regex::escape(pat))
                            .case_insensitive(true)
                            .build()
                    })
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        let mut lineno = 1usize;
        let mut pos = 0usize;
        let n = raw_data.len();
        let max_line = lines_range.map(|(_, e)| e).unwrap_or(usize::MAX);
        let min_line = lines_range.map(|(s, _)| s).unwrap_or(1);

        while pos < n && lineno <= max_line {
            let line_end = memchr_newline(&raw_data[pos..])
                .map(|off| pos + off)
                .unwrap_or(n);
            if lineno >= min_line {
                let mut slice = &raw_data[pos..line_end];
                if slice.last() == Some(&b'\r') {
                    slice = &slice[..slice.len() - 1];
                }
                if let Some(ref rx) = compiled_rx {
                    let line_str = String::from_utf8_lossy(slice);
                    if rx.is_match(&line_str) {
                        let _ = writeln!(out, "{lineno}: {line_str}");
                    }
                } else {
                    out.extend_from_slice(slice);
                    out.push(b'\n');
                }
            }
            if line_end == n {
                break;
            }
            pos = line_end + 1;
            lineno += 1;
        }
    }

    let mut truncated = false;
    if max_bytes > 0 && out.len() > max_bytes {
        truncated = true;
        let orig_len = out.len();
        out.truncate(max_bytes);
        while std::str::from_utf8(&out).is_err() && !out.is_empty() {
            out.pop();
        }
        let suffix = format!(
            "\n[VESPER TX TRUNCATED] Showing first {max_bytes} of {orig_len} bytes; use --lines START:END, --grep PATTERN, or --max-bytes 0.\n"
        );
        out.extend_from_slice(suffix.as_bytes());
    }

    Ok(RecallResult {
        stdout_bytes: out,
        sha256_verified: verify,
        raw_bytes: raw_len,
        raw_lines,
        mode,
        truncated,
    })
}

#[inline]
fn memchr_newline(buf: &[u8]) -> Option<usize> {
    buf.iter().position(|&b| b == b'\n')
}
