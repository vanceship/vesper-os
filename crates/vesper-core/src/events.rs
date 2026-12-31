//! Append-only `events.jsonl` writer and sequence cursor reader.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::os::fd::AsRawFd;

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
}

// Parse byte lines independently so an invalid UTF-8 or malformed record cannot
// hide later valid events. An otherwise complete final line can be recovered.
fn scan_records(
    file: &File,
    mut on_event: impl FnMut(EventEnvelope) -> bool,
) -> Result<bool, CoreError> {
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut needs_newline = false;
    while reader.read_until(b'\n', &mut line)? != 0 {
        needs_newline = !line.ends_with(b"\n");
        if let Ok(event) = serde_json::from_slice(&line) {
            if !on_event(event) {
                break;
            }
        }
        line.clear();
    }
    Ok(needs_newline)
}

#[cfg(unix)]
fn lock_file(file: &File, operation: libc::c_int) -> io::Result<()> {
    // The descriptor is valid while borrowed and owns the lock until close.
    while unsafe { libc::flock(file.as_raw_fd(), operation) } == -1 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    Ok(())
}

impl EventLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref().to_path_buf();
        open_append_0600_nofollow(&path)?;
        Ok(Self { path })
    }

    pub fn append(&mut self, ts_ms: i64, kind: &str, payload: Value) -> Result<EventEnvelope, CoreError> {
        let mut file = open_append_0600_nofollow(&self.path)?;
        // The lock is released when this descriptor is closed, including errors.
        #[cfg(unix)]
        lock_file(&file, libc::LOCK_EX)?;
        file.seek(SeekFrom::Start(0))?;
        let mut high_water = 0u64;
        let needs_newline = scan_records(&file, |event| {
            high_water = high_water.max(event.seq);
            true
        })?;
        let seq = high_water.checked_add(1).ok_or_else(|| {
            io::Error::other("event sequence exhausted")
        })?;
        let event = EventEnvelope { seq, ts_ms, kind: kind.to_string(), payload };
        let mut bytes = Vec::new();
        if needs_newline {
            bytes.push(b'\n');
        }
        serde_json::to_writer(&mut bytes, &event)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.sync_data()?;
        Ok(event)
    }

    /// Reads up to `limit` events strictly after `after_seq`, returning `(events, new_cursor_seq)`.
    pub fn read_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<(Vec<EventEnvelope>, u64), CoreError> {
        if limit == 0 {
            return Ok((Vec::new(), after_seq));
        }
        let file = match open_read_nofollow(&self.path) {
            Ok(file) => file,
            Err(CoreError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                return Ok((Vec::new(), after_seq));
            }
            Err(err) => return Err(err),
        };
        #[cfg(unix)]
        lock_file(&file, libc::LOCK_SH)?;
        let mut out = Vec::new();
        let mut cursor = after_seq;
        scan_records(&file, |event| {
            if event.seq > cursor {
                cursor = event.seq;
                out.push(event);
            }
            out.len() < limit
        })?;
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
