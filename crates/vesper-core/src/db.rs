//! Unified SQLite WAL state database and dual FTS5 (`porter` + `trigram`) schema bootstrap.

use std::fs;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rusqlite::{params, Connection};

use crate::fs_safe::{ensure_no_symlink_components, ensure_secure_dir};
use crate::policy::NetSavedBreakdown;
use crate::CoreError;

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

    pub fn search_porter(&self, query: &str, limit: usize) -> Result<Vec<String>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT chunk_id FROM chunks_fts_porter WHERE chunks_fts_porter MATCH ?1 ORDER BY rank LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![query, limit as i64], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
    }

    pub fn search_trigram(&self, substring: &str, limit: usize) -> Result<Vec<String>, CoreError> {
        let quoted = format!("\"{}\"", substring.replace('"', "\"\""));
        let mut stmt = self.conn.prepare(
            "SELECT chunk_id FROM chunks_fts_trigram WHERE chunks_fts_trigram MATCH ?1 ORDER BY rank LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![quoted, limit as i64], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CoreError::from)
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
    }
}
