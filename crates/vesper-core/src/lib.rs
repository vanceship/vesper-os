//! `vesper-core`: Symlink-safe filesystem primitives, SHA-256 CAS, SQLite WAL + dual FTS5 state,
//! append-only `events.jsonl` stream, and cache-honest Policy IR types.

pub mod cas;
pub mod db;
pub mod events;
pub mod fs_safe;
pub mod policy;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("symlink refused: {0}")]
    SymlinkRefused(String),

    #[error("unsafe path refused: {0}")]
    UnsafePath(String),

    #[error("invalid SHA-256 digest: {0}")]
    InvalidDigest(String),

    #[error("[VESPER INTEGRITY ERROR] CAS SHA-256 integrity mismatch: expected {expected}, got {actual}")]
    IntegrityMismatch { expected: String, actual: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
