//! Unified SQLite WAL state database, dual FTS5 (`porter` + `trigram`) RRF search,
//! lossless page recall ledger, and retry circuit-breaker persistence.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::fs_safe::{ensure_no_symlink_components, ensure_secure_dir};
use crate::policy::NetSavedBreakdown;
use crate::CoreError;

/// Reciprocal Rank Fusion smoothing constant (`k = 60`).
pub const RRF_K: f64 = 60.0;

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events_index (
    seq INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    session_id TEXT,
    blob_sha256 TEXT
);

CREATE TABLE IF NOT EXISTS pages (
    page_id TEXT PRIMARY KEY,
    cmd_summary TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    raw_bytes INTEGER NOT NULL,
    raw_lines INTEGER NOT NULL,
    folded_bytes INTEGER NOT NULL,
    blob_sha256 TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    readback_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS chunks_meta (
    chunk_id TEXT PRIMARY KEY,
    source_ref TEXT NOT NULL,
    line_start INTEGER NOT NULL,
    line_end INTEGER NOT NULL,
    body TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chunks_meta_ref ON chunks_meta(source_ref);

CREATE TABLE IF NOT EXISTS retry_breaker (
    cmd_hash TEXT PRIMARY KEY,
    cmd_summary TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL,
    last_exit_code INTEGER NOT NULL,
    last_error_sig TEXT NOT NULL,
    last_ws_fingerprint TEXT NOT NULL,
    last_page_id TEXT NOT NULL,
    updated_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_savings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    source TEXT NOT NULL,
    uncached_tokens_saved INTEGER NOT NULL,
    cached_tokens_saved INTEGER NOT NULL,
    recall_tokens_spent INTEGER NOT NULL,
    retry_penalty_tokens INTEGER NOT NULL,
    net_honest_tokens INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hook_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    host TEXT NOT NULL,
    decision TEXT NOT NULL,
    gate TEXT,
    latency_us INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts_porter USING fts5(
    chunk_id UNINDEXED,
    source_ref UNINDEXED,
    body,
    tokenize = 'porter unicode61'
);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts_trigram USING fts5(
    chunk_id UNINDEXED,
    source_ref UNINDEXED,
    body,
    tokenize = 'trigram'
);
";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRecord {
    pub page_id: String,
    pub cmd_summary: String,
    pub exit_code: i32,
    pub raw_bytes: usize,
    pub raw_lines: usize,
    pub folded_bytes: usize,
    pub blob_sha256: String,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkInput {
    pub chunk_id: String,
    pub line_start: usize,
    pub line_end: usize,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub chunk_id: String,
    pub ref_id: String,
    pub line_start: usize,
    pub line_end: usize,
    pub rrf_score: f64,
    pub porter_rank: Option<usize>,
    pub trigram_rank: Option<usize>,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryBreakerEntry {
    pub cmd_hash: String,
    pub cmd_summary: String,
    pub consecutive_failures: u32,
    pub last_exit_code: i32,
    pub last_error_sig: String,
    pub last_ws_fingerprint: String,
    pub last_page_id: String,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LedgerStateSummary {
    pub total_pages: u64,
    pub exit_zero_pages: u64,
    pub exit_nonzero_pages: u64,
    pub gross_raw_bytes: u64,
    pub gross_folded_bytes: u64,
    pub total_readbacks: u64,
    pub page_digests: Vec<String>,
    pub savings: Option<NetSavedBreakdown>,
    pub savings_event_count: u64,
    pub hazards_blocked: u64,
    pub retry_loops_broken: u64,
    pub hook_latencies_us: Vec<i64>,
}

pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    /// Opens an on-disk SQLite database in WAL mode with `0600` permissions and dual FTS5 indexes.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = db_path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_secure_dir(parent)?;
            }
        }
        ensure_no_symlink_components(path)?;
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            if path.exists() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
        }
        let mut db = Self { conn };
        db.bootstrap(true)?;
        Ok(db)
    }

    /// Opens an existing on-disk SQLite database read-only without running DDL bootstrap,
    /// shaving ~1.5 ms off `vesper search` cold-start queries.
    pub fn open_readonly_fast(db_path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = db_path.as_ref();
        ensure_no_symlink_components(path)?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_millis(2000))?;
        Ok(Self { conn })
    }

    /// Opens an in-memory SQLite database with the identical dual FTS5 schema.
    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let mut db = Self { conn };
        db.bootstrap(false)?;
        Ok(db)
    }

    fn bootstrap(&mut self, enable_wal: bool) -> Result<(), CoreError> {
        self.conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        if enable_wal {
            let _: String = self
                .conn
                .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
        }
        self.conn.execute_batch(
            "PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;
        self.conn.execute_batch(SCHEMA_SQL)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', '1.0')",
            [],
        )?;
        Ok(())
    }

    pub fn journal_mode(&self) -> Result<String, CoreError> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        Ok(mode.to_lowercase())
    }

    /// Indexes a text chunk simultaneously into both `porter` and `trigram` FTS5 tables.
    pub fn index_chunk(&self, chunk_id: &str, source_ref: &str, body: &str) -> Result<(), CoreError> {
        let transaction = self.conn.unchecked_transaction()?;
        transaction.execute(
            "INSERT OR REPLACE INTO chunks_meta(chunk_id, source_ref, line_start, line_end, body)
             VALUES (?1, ?2, 1, 1, ?3)",
            params![chunk_id, source_ref, body],
        )?;
        transaction.execute(
            "INSERT INTO chunks_fts_porter(chunk_id, source_ref, body) VALUES (?1, ?2, ?3)",
            params![chunk_id, source_ref, body],
        )?;
        transaction.execute(
            "INSERT INTO chunks_fts_trigram(chunk_id, source_ref, body) VALUES (?1, ?2, ?3)",
            params![chunk_id, source_ref, body],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn has_page(&self, page_id: &str) -> Result<bool, CoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pages WHERE page_id = ?1",
            params![page_id],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// Verifies SQLite quick-check health and returns `(blob_sha256, readback_count)` if `page_id` is recorded.
    pub fn verify_page_digest_readonly(
        &self,
        page_id: &str,
        strict_quick_check: bool,
    ) -> Result<Option<(String, i64)>, CoreError> {
        let page_cnt: i64 = self
            .conn
            .query_row("PRAGMA page_count;", [], |r| r.get(0))?;
        if page_cnt <= 0 {
            return Err(CoreError::IntegrityMismatch {
                expected: "non-empty sqlite database".to_string(),
                actual: "0 sqlite pages".to_string(),
            });
        }
        if strict_quick_check {
            let qc: String = self
                .conn
                .query_row("PRAGMA quick_check(1);", [], |r| r.get(0))?;
            if !qc.eq_ignore_ascii_case("ok") {
                return Err(CoreError::IntegrityMismatch {
                    expected: "sqlite quick_check=ok".to_string(),
                    actual: qc,
                });
            }
        }
        let has_tbl: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='pages'",
            [],
            |r| r.get(0),
        )?;
        if has_tbl == 0 {
            if strict_quick_check {
                return Err(CoreError::IntegrityMismatch {
                    expected: "sqlite pages table present".to_string(),
                    actual: "missing pages table".to_string(),
                });
            }
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                "SELECT blob_sha256, readback_count FROM pages WHERE page_id = ?1",
                params![page_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?;
        Ok(row)
    }

    /// Atomically persists a folded `exit 0` or `exit != 0` page, its line-addressed dual-FTS5 chunks,
    /// and its cache-aware `NetSavedBreakdown` ledger row.
    pub fn record_folded_page(
        &self,
        page: &PageRecord,
        chunks: &[ChunkInput],
        breakdown: &NetSavedBreakdown,
    ) -> Result<(), CoreError> {
        let transaction = self.conn.unchecked_transaction()?;
        transaction.execute(
            "INSERT INTO pages(
                page_id, cmd_summary, exit_code, raw_bytes, raw_lines,
                folded_bytes, blob_sha256, created_ms, readback_count
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)
             ON CONFLICT(page_id) DO UPDATE SET
                cmd_summary = excluded.cmd_summary,
                exit_code = excluded.exit_code,
                folded_bytes = excluded.folded_bytes,
                created_ms = excluded.created_ms",
            params![
                page.page_id,
                page.cmd_summary,
                page.exit_code,
                page.raw_bytes as i64,
                page.raw_lines as i64,
                page.folded_bytes as i64,
                page.blob_sha256,
                page.created_ms,
            ],
        )?;

        let existing_chunks: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM chunks_meta WHERE source_ref = ?1",
            params![page.page_id],
            |r| r.get(0),
        )?;
        if existing_chunks == 0 {
            for chk in chunks {
                transaction.execute(
                    "INSERT OR REPLACE INTO chunks_meta(chunk_id, source_ref, line_start, line_end, body)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        chk.chunk_id,
                        page.page_id,
                        chk.line_start as i64,
                        chk.line_end as i64,
                        chk.body,
                    ],
                )?;
                transaction.execute(
                    "INSERT INTO chunks_fts_porter(chunk_id, source_ref, body) VALUES (?1, ?2, ?3)",
                    params![chk.chunk_id, page.page_id, chk.body],
                )?;
                transaction.execute(
                    "INSERT INTO chunks_fts_trigram(chunk_id, source_ref, body) VALUES (?1, ?2, ?3)",
                    params![chk.chunk_id, page.page_id, chk.body],
                )?;
            }
        }

        transaction.execute(
            "INSERT INTO ledger_savings(
                ts_ms, source, uncached_tokens_saved, cached_tokens_saved,
                recall_tokens_spent, retry_penalty_tokens, net_honest_tokens
             ) VALUES (?1, 'exec_fold', ?2, ?3, ?4, ?5, ?6)",
            params![
                page.created_ms,
                breakdown.uncached_saved_tokens,
                breakdown.cached_read_saved_tokens,
                breakdown.recall_spent_tokens,
                breakdown.retry_penalty_tokens,
                breakdown.net_honest_tokens,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Logs recall token spend when `vesper page` reads back lines from CAS, honestly deducting
    /// recall overhead from `NetSavedBreakdown`.
    pub fn record_page_recall(
        &self,
        page_id: &str,
        ts_ms: i64,
        recall_tokens: i64,
    ) -> Result<(), CoreError> {
        let transaction = self.conn.unchecked_transaction()?;
        transaction.execute(
            "UPDATE pages SET readback_count = readback_count + 1 WHERE page_id = ?1",
            params![page_id],
        )?;
        let bd = NetSavedBreakdown::compute(0, 0, recall_tokens.max(0), 0);
        transaction.execute(
            "INSERT INTO ledger_savings(
                ts_ms, source, uncached_tokens_saved, cached_tokens_saved,
                recall_tokens_spent, retry_penalty_tokens, net_honest_tokens
             ) VALUES (?1, 'page_recall', ?2, ?3, ?4, ?5, ?6)",
            params![
                ts_ms,
                bd.uncached_saved_tokens,
                bd.cached_read_saved_tokens,
                bd.recall_spent_tokens,
                bd.retry_penalty_tokens,
                bd.net_honest_tokens,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn search_porter(&self, query: &str, limit: usize) -> Result<Vec<String>, CoreError> {
        let Some(safe_q) = build_porter_fts_query(query) else {
            return Ok(Vec::new());
        };
        let mut stmt = self.conn.prepare(
            "SELECT chunk_id FROM chunks_fts_porter WHERE chunks_fts_porter MATCH ?1 ORDER BY rank LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![safe_q, limit as i64], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }

    pub fn search_trigram(&self, substring: &str, limit: usize) -> Result<Vec<String>, CoreError> {
        let trimmed = substring.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        if trimmed.chars().count() < 3 {
            let pat = format!("%{}%", trimmed.replace('%', "\\%").replace('_', "\\_"));
            let mut stmt = self.conn.prepare(
                "SELECT chunk_id FROM chunks_meta WHERE body LIKE ?1 ESCAPE '\\' LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![pat, limit as i64], |r| r.get::<_, String>(0))?;
            return rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from);
        }
        let quoted = format!("\"{}\"", trimmed.replace('"', "\"\""));
        let mut stmt = self.conn.prepare(
            "SELECT chunk_id FROM chunks_fts_trigram WHERE chunks_fts_trigram MATCH ?1 ORDER BY rank LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![quoted, limit as i64], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }

    /// Runs Reciprocal Rank Fusion (`k = 60`) across `porter` and `trigram` FTS5 indexes.
    pub fn search_rrf(
        &self,
        query: &str,
        filter_ref: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SearchHit>, CoreError> {
        let trimmed = query.trim();
        if trimmed.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let fetch_k = (limit.saturating_mul(4)).max(32) as i64;

        let mut porter_ids: Vec<String> = Vec::new();
        if let Some(safe_q) = build_porter_fts_query(trimmed) {
            if let Some(r_id) = filter_ref {
                let mut stmt = self.conn.prepare(
                    "SELECT chunk_id FROM chunks_fts_porter
                     WHERE chunks_fts_porter MATCH ?1 AND source_ref = ?2
                     ORDER BY rank LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![safe_q, r_id, fetch_k], |r| r.get::<_, String>(0))?;
                for item in rows.flatten() {
                    porter_ids.push(item);
                }
            } else {
                let mut stmt = self.conn.prepare(
                    "SELECT chunk_id FROM chunks_fts_porter
                     WHERE chunks_fts_porter MATCH ?1
                     ORDER BY rank LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![safe_q, fetch_k], |r| r.get::<_, String>(0))?;
                for item in rows.flatten() {
                    porter_ids.push(item);
                }
            }
        }

        let mut trigram_ids: Vec<String> = Vec::new();
        if trimmed.chars().count() >= 3 {
            let quoted = format!("\"{}\"", trimmed.replace('"', "\"\""));
            if let Some(r_id) = filter_ref {
                let mut stmt = self.conn.prepare(
                    "SELECT chunk_id FROM chunks_fts_trigram
                     WHERE chunks_fts_trigram MATCH ?1 AND source_ref = ?2
                     ORDER BY rank LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![quoted, r_id, fetch_k], |r| r.get::<_, String>(0))?;
                for item in rows.flatten() {
                    trigram_ids.push(item);
                }
            } else {
                let mut stmt = self.conn.prepare(
                    "SELECT chunk_id FROM chunks_fts_trigram
                     WHERE chunks_fts_trigram MATCH ?1
                     ORDER BY rank LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![quoted, fetch_k], |r| r.get::<_, String>(0))?;
                for item in rows.flatten() {
                    trigram_ids.push(item);
                }
            }
        } else {
            let pat = format!("%{}%", trimmed.replace('%', "\\%").replace('_', "\\_"));
            if let Some(r_id) = filter_ref {
                let mut stmt = self.conn.prepare(
                    "SELECT chunk_id FROM chunks_meta
                     WHERE source_ref = ?1 AND body LIKE ?2 ESCAPE '\\' LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![r_id, pat, fetch_k], |r| r.get::<_, String>(0))?;
                for item in rows.flatten() {
                    trigram_ids.push(item);
                }
            } else {
                let mut stmt = self.conn.prepare(
                    "SELECT chunk_id FROM chunks_meta
                     WHERE body LIKE ?1 ESCAPE '\\' LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![pat, fetch_k], |r| r.get::<_, String>(0))?;
                for item in rows.flatten() {
                    trigram_ids.push(item);
                }
            }
        }

        #[derive(Default)]
        struct RankEntry {
            score: f64,
            porter_rank: Option<usize>,
            trigram_rank: Option<usize>,
        }

        let mut fused: HashMap<String, RankEntry> = HashMap::new();
        for (idx, cid) in porter_ids.iter().enumerate() {
            let r1 = idx + 1;
            let e = fused.entry(cid.clone()).or_default();
            if e.porter_rank.is_none() {
                e.porter_rank = Some(r1);
                e.score += 1.0 / (RRF_K + r1 as f64);
            }
        }
        for (idx, cid) in trigram_ids.iter().enumerate() {
            let r1 = idx + 1;
            let e = fused.entry(cid.clone()).or_default();
            if e.trigram_rank.is_none() {
                e.trigram_rank = Some(r1);
                e.score += 1.0 / (RRF_K + r1 as f64);
            }
        }

        let mut ranked: Vec<(String, RankEntry)> = fused.into_iter().collect();
        ranked.sort_by(|a, b| {
            b.1.score
                .partial_cmp(&a.1.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        ranked.truncate(limit);

        let mut meta_stmt = self.conn.prepare(
            "SELECT source_ref, line_start, line_end, body FROM chunks_meta WHERE chunk_id = ?1",
        )?;
        let mut out = Vec::with_capacity(ranked.len());
        for (cid, entry) in ranked {
            if let Some((ref_id, ls, le, body)) = meta_stmt
                .query_row(params![cid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? as usize,
                        r.get::<_, i64>(2)? as usize,
                        r.get::<_, String>(3)?,
                    ))
                })
                .optional()?
            {
                out.push(SearchHit {
                    chunk_id: cid,
                    ref_id,
                    line_start: ls,
                    line_end: le,
                    rrf_score: entry.score,
                    porter_rank: entry.porter_rank,
                    trigram_rank: entry.trigram_rank,
                    snippet: extract_matching_snippet(&body, trimmed),
                });
            }
        }
        Ok(out)
    }

    pub fn get_retry_entry(&self, cmd_hash: &str) -> Result<Option<RetryBreakerEntry>, CoreError> {
        self.conn
            .query_row(
                "SELECT cmd_hash, cmd_summary, consecutive_failures, last_exit_code,
                        last_error_sig, last_ws_fingerprint, last_page_id, updated_ms
                 FROM retry_breaker WHERE cmd_hash = ?1",
                params![cmd_hash],
                |r| {
                    Ok(RetryBreakerEntry {
                        cmd_hash: r.get(0)?,
                        cmd_summary: r.get(1)?,
                        consecutive_failures: r.get::<_, i64>(2)? as u32,
                        last_exit_code: r.get(3)?,
                        last_error_sig: r.get(4)?,
                        last_ws_fingerprint: r.get(5)?,
                        last_page_id: r.get(6)?,
                        updated_ms: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(CoreError::from)
    }

    pub fn clear_retry_entry(&self, cmd_hash: &str) -> Result<(), CoreError> {
        self.conn.execute(
            "DELETE FROM retry_breaker WHERE cmd_hash = ?1",
            params![cmd_hash],
        )?;
        Ok(())
    }

    pub fn upsert_retry_entry(&self, entry: &RetryBreakerEntry) -> Result<(), CoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO retry_breaker(
                cmd_hash, cmd_summary, consecutive_failures, last_exit_code,
                last_error_sig, last_ws_fingerprint, last_page_id, updated_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.cmd_hash,
                entry.cmd_summary,
                entry.consecutive_failures as i64,
                entry.last_exit_code,
                entry.last_error_sig,
                entry.last_ws_fingerprint,
                entry.last_page_id,
                entry.updated_ms,
            ],
        )?;
        Ok(())
    }

    pub fn record_hook_metric(
        &self,
        ts_ms: i64,
        host: &str,
        decision: &str,
        gate: Option<&str>,
        latency_us: i64,
    ) -> Result<(), CoreError> {
        self.conn.execute(
            "INSERT INTO hook_metrics(ts_ms, host, decision, gate, latency_us)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ts_ms, host, decision, gate, latency_us],
        )?;
        Ok(())
    }

    pub fn record_event_index(
        &self,
        seq: u64,
        ts_ms: i64,
        kind: &str,
        session_id: Option<&str>,
        blob_sha256: Option<&str>,
    ) -> Result<(), CoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO events_index(seq, ts_ms, kind, session_id, blob_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![seq as i64, ts_ms, kind, session_id, blob_sha256],
        )?;
        Ok(())
    }

    pub fn record_savings(
        &self,
        ts_ms: i64,
        source: &str,
        breakdown: &NetSavedBreakdown,
    ) -> Result<(), CoreError> {
        self.conn.execute(
            "INSERT INTO ledger_savings(
                ts_ms, source, uncached_tokens_saved, cached_tokens_saved,
                recall_tokens_spent, retry_penalty_tokens, net_honest_tokens
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                ts_ms,
                source,
                breakdown.uncached_saved_tokens,
                breakdown.cached_read_saved_tokens,
                breakdown.recall_spent_tokens,
                breakdown.retry_penalty_tokens,
                breakdown.net_honest_tokens,
            ],
        )?;
        Ok(())
    }

    /// Aggregates real on-disk ledger totals for `vesper card` / `vesper gain` (`0` fabricated numbers).
    pub fn summarize_state(&self) -> Result<LedgerStateSummary, CoreError> {
        let mut summary = LedgerStateSummary::default();

        let (tot_p, ez_p, enz_p, raw_b, fold_b, rbs): (i64, i64, i64, i64, i64, i64) =
            self.conn.query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN exit_code = 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN exit_code != 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(raw_bytes), 0),
                    COALESCE(SUM(folded_bytes), 0),
                    COALESCE(SUM(readback_count), 0)
                 FROM pages",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )?;
        summary.total_pages = tot_p.max(0) as u64;
        summary.exit_zero_pages = ez_p.max(0) as u64;
        summary.exit_nonzero_pages = enz_p.max(0) as u64;
        summary.gross_raw_bytes = raw_b.max(0) as u64;
        summary.gross_folded_bytes = fold_b.max(0) as u64;
        summary.total_readbacks = rbs.max(0) as u64;

        {
            let mut stmt = self
                .conn
                .prepare("SELECT blob_sha256 FROM pages ORDER BY created_ms DESC LIMIT 512")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for d in rows.flatten() {
                summary.page_digests.push(d);
            }
        }

        let (sav_cnt, unc, cac, rec, pen): (i64, i64, i64, i64, i64) = self.conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(uncached_tokens_saved), 0),
                COALESCE(SUM(cached_tokens_saved), 0),
                COALESCE(SUM(recall_tokens_spent), 0),
                COALESCE(SUM(retry_penalty_tokens), 0)
             FROM ledger_savings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        summary.savings_event_count = sav_cnt.max(0) as u64;
        summary.savings = Some(NetSavedBreakdown::compute(unc, cac, rec, pen));

        let hazards_db: i64 = self.conn.query_row(
            "SELECT
                (SELECT COUNT(*) FROM events_index WHERE kind LIKE 'guard.%' AND kind <> 'guard.allow') +
                (SELECT COUNT(*) FROM hook_metrics WHERE decision IN ('deny', 'ask', 'block'))",
            [],
            |r| r.get(0),
        )?;
        summary.hazards_blocked = hazards_db.max(0) as u64;

        let retries_db: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM events_index WHERE kind = 'retry.circuit_breaker'",
            [],
            |r| r.get(0),
        )?;
        summary.retry_loops_broken = retries_db.max(0) as u64;

        {
            let mut stmt = self
                .conn
                .prepare("SELECT latency_us FROM hook_metrics ORDER BY ts_ms DESC LIMIT 256")?;
            let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
            for us in rows.flatten() {
                if us >= 0 {
                    summary.hook_latencies_us.push(us);
                }
            }
        }

        Ok(summary)
    }
}

fn build_porter_fts_query(raw: &str) -> Option<String> {
    let mut toks: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in raw.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            toks.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    if toks.is_empty() {
        return None;
    }
    if toks.len() == 1 {
        Some(format!("\"{}\"", toks[0].replace('"', "\"\"")))
    } else {
        Some(
            toks.iter()
                .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
                .collect::<Vec<_>>()
                .join(" OR "),
        )
    }
}

fn extract_matching_snippet(body: &str, query: &str) -> String {
    let q_low = query.to_lowercase();
    let toks: Vec<&str> = q_low
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();

    let mut best_line = "";
    let mut best_score = 0usize;
    for ln in body.lines() {
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        if best_line.is_empty() {
            best_line = t;
        }
        let l_low = t.to_lowercase();
        let mut sc = 0usize;
        if l_low.contains(&q_low) {
            sc += 100;
        }
        for tok in &toks {
            if l_low.contains(tok) {
                sc += 10;
            } else if tok.chars().count() >= 5 {
                let stem: String = tok.chars().take(tok.chars().count() - 2).collect();
                if stem.len() >= 4 && l_low.contains(&stem) {
                    sc += 4;
                }
            }
        }
        if sc > best_score {
            best_score = sc;
            best_line = t;
        }
    }

    if best_line.chars().count() <= 140 {
        best_line.to_string()
    } else {
        let mut s: String = best_line.chars().take(137).collect();
        s.push_str("...");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn sqlite_wal_0600_and_dual_fts5_porter_and_trigram_work() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("state.sqlite");
        let db = StateDb::open(&db_path).expect("open state db");
        assert_eq!(db.journal_mode().expect("journal mode"), "wal");

        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(&db_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        db.index_chunk(
            "chk-1",
            "page-01",
            "Database migrations failed with error code E_SHARD_409_CONFLICT during bootstrap",
        )
        .expect("index chunk");

        // Porter stemmer matches inflected word "migrating" -> "migrations".
        let porter_hits = db.search_porter("migrating", 5).expect("porter search");
        assert_eq!(porter_hits, vec!["chk-1".to_string()]);

        // Trigram tokenizer matches exact mid-identifier substring "SHARD_409".
        let trigram_hits = db.search_trigram("SHARD_409", 5).expect("trigram search");
        assert_eq!(trigram_hits, vec!["chk-1".to_string()]);

        // Dual-FTS5 RRF search combines porter + trigram ranks deterministically.
        let rrf_hits = db.search_rrf("migrating SHARD_409", Some("page-01"), 5).expect("rrf");
        assert_eq!(rrf_hits.len(), 1);
        assert_eq!(rrf_hits[0].ref_id, "page-01");
        assert!(rrf_hits[0].porter_rank.is_some());
    }
}
