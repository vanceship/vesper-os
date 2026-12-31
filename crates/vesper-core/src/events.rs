//! Append-only `events.jsonl` writer and sequence cursor reader.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fs_safe::{open_append_0600_nofollow, open_read_nofollow};
use crate::CoreError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EventEnvelope {
    pub seq: u64,
    pub ts_ms: i64,
    pub kind: String,
    pub payload: Value,
}

#[derive(Debug)]
pub struct EventLog {
    path: PathBuf,
    next_seq: u64,
}

impl EventLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref().to_path_buf();
        let _ = open_append_0600_nofollow(&path)?;
        let last_seq = Self::scan_high_water_seq(&path)?;
        Ok(Self {
            path,
            next_seq: last_seq + 1,
        })
    }

    fn scan_high_water_seq(path: &Path) -> Result<u64, CoreError> {
        if !path.exists() {
            return Ok(0);
        }
        let file = open_read_nofollow(path)?;
        let reader = BufReader::new(file);
        let mut max_seq = 0u64;
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let env: EventEnvelope = serde_json::from_str(trimmed)?;
            if env.seq > max_seq {
                max_seq = env.seq;
            }
        }
        Ok(max_seq)
    }

    pub fn append(&mut self, ts_ms: i64, kind: &str, payload: Value) -> Result<EventEnvelope, CoreError> {
        let env = EventEnvelope {
            seq: self.next_seq,
            ts_ms,
            kind: kind.to_string(),
            payload,
        };
        let mut line = serde_json::to_vec(&env)?;
        line.push(b'\n');

        let mut file = open_append_0600_nofollow(&self.path)?;
        file.write_all(&line)?;
        file.sync_data()?;
        self.next_seq += 1;
        Ok(env)
    }

    /// Reads up to `limit` events strictly after `after_seq`, returning `(events, new_cursor_seq)`.
    pub fn read_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<(Vec<EventEnvelope>, u64), CoreError> {
        if !self.path.exists() || limit == 0 {
            return Ok((Vec::new(), after_seq));
        }
        let file = open_read_nofollow(&self.path)?;
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        let mut cursor = after_seq;
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let env: EventEnvelope = serde_json::from_str(trimmed)?;
            if env.seq > after_seq {
                cursor = cursor.max(env.seq);
                out.push(env);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok((out, cursor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn append_and_incremental_cursor_catchup_across_reopen() {
        let tmp = TempDir::new().expect("tempdir");
        let log_path = tmp.path().join("events.jsonl");

        {
            let mut log = EventLog::open(&log_path).expect("open");
            let e1 = log.append(1000, "guard.deny", json!({"gate": "G1"})).expect("e1");
            let e2 = log.append(1005, "pager.fold", json!({"saved": 4200})).expect("e2");
            assert_eq!(e1.seq, 1);
            assert_eq!(e2.seq, 2);
        }

        let mut reopened = EventLog::open(&log_path).expect("reopen");
        let e3 = reopened
            .append(1010, "pager.recall", json!({"page_id": "pg-01"}))
            .expect("e3");
        assert_eq!(e3.seq, 3);

        let (batch1, cur1) = reopened.read_since(0, 2).expect("batch1");
        assert_eq!(batch1.len(), 2);
        assert_eq!(cur1, 2);

        let (batch2, cur2) = reopened.read_since(cur1, 10).expect("batch2");
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].kind, "pager.recall");
        assert_eq!(cur2, 3);
    }
}
