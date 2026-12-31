//! Content-Addressed Storage (`blobs/sha256/<prefix>/<digest>`) with verified read/write.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::fs_safe::{atomic_write_0600, ensure_secure_dir, read_bytes_nofollow};
use crate::CoreError;

/// Computes lowercase 64-char SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Validates strict 64-character lowercase hexadecimal SHA-256 digest.
pub fn validate_sha256_digest(digest: &str) -> Result<(), CoreError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CoreError::InvalidDigest(digest.to_string()));
    }
    Ok(())
}

/// Local content-addressed blob store under `<state_root>/blobs/sha256/<prefix>/<digest>`.
#[derive(Debug, Clone)]
pub struct CasStore {
    blobs_root: PathBuf,
}

impl CasStore {
    pub fn new(state_root: impl AsRef<Path>) -> Result<Self, CoreError> {
        let blobs_root = state_root.as_ref().join("blobs").join("sha256");
        ensure_secure_dir(&blobs_root)?;
        Ok(Self { blobs_root })
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf, CoreError> {
        validate_sha256_digest(digest)?;
        let prefix = &digest[..2];
        Ok(self.blobs_root.join(prefix).join(digest))
    }

    /// Writes `data` losslessly into CAS and returns its verified 64-hex SHA-256 digest.
    pub fn put(&self, data: &[u8]) -> Result<String, CoreError> {
        let digest = sha256_hex(data);
        let path = self.blob_path(&digest)?;
        if path.exists() {
            let existing = read_bytes_nofollow(&path)?;
            if sha256_hex(&existing) == digest {
                return Ok(digest);
            }
        }
        atomic_write_0600(&path, data)?;
        Ok(digest)
    }

    /// Reads and cryptographically verifies a blob by its SHA-256 digest.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>, CoreError> {
        let path = self.blob_path(digest)?;
        let data = read_bytes_nofollow(&path)?;
        let actual = sha256_hex(&data);
        if actual != digest {
            return Err(CoreError::IntegrityMismatch {
                expected: digest.to_string(),
                actual,
            });
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn cas_put_get_round_trip_and_tamper_detection() {
        let tmp = TempDir::new().expect("tempdir");
        let cas = CasStore::new(tmp.path()).expect("cas init");
        let payload = b"lossless build output line 1\nline 2\n";
        let digest = cas.put(payload).expect("put");
        assert_eq!(digest.len(), 64);

        let expected_rel = tmp
            .path()
            .join("blobs")
            .join("sha256")
            .join(&digest[..2])
            .join(&digest);
        assert!(expected_rel.is_file());

        let loaded = cas.get(&digest).expect("get");
        assert_eq!(loaded, payload);

        // Tamper with stored bytes -> get must fail closed.
        fs::write(&expected_rel, b"corrupted").expect("tamper");
        let err = cas.get(&digest).unwrap_err();
        assert!(matches!(err, CoreError::IntegrityMismatch { .. }));
    }

    #[test]
    fn cas_rejects_invalid_or_traversal_digest() {
        let tmp = TempDir::new().expect("tempdir");
        let cas = CasStore::new(tmp.path()).expect("cas init");
        assert!(matches!(
            cas.get("../etc/passwd").unwrap_err(),
            CoreError::InvalidDigest(_)
        ));
        assert!(matches!(
            cas.get(&"A".repeat(64)).unwrap_err(),
            CoreError::InvalidDigest(_)
        ));
    }
}
