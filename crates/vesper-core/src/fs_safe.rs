//! Safe symlink-refusing path checks and atomic `0600` file primitives.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use crate::CoreError;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Rejects any path where an existing ancestor or the leaf itself is a symlink.
pub fn ensure_no_symlink_components(path: &Path) -> Result<(), CoreError> {
    let mut acc = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => acc.push(Path::new("/")),
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::CurDir => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
            }
            Component::ParentDir => {
                return Err(CoreError::UnsafePath(format!(
                    "parent traversal component refused in {}",
                    path.display()
                )));
            }
            Component::Normal(seg) => acc.push(seg),
        }
        if let Ok(meta) = fs::symlink_metadata(&acc) {
            if meta.file_type().is_symlink() {
                #[cfg(target_os = "macos")]
                if acc != path && (acc == Path::new("/tmp") || acc == Path::new("/var")) {
                    continue;
                }
                return Err(CoreError::SymlinkRefused(acc.display().to_string()));
            }
        }
    }
    Ok(())
}

/// Ensures directory exists with `0700` permissions on Unix and zero symlink components.
pub fn ensure_secure_dir(dir: &Path) -> Result<(), CoreError> {
    ensure_no_symlink_components(dir)?;
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(dir)?;
    }
    ensure_no_symlink_components(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(CoreError::UnsafePath(format!(
            "expected directory at {}",
            dir.display()
        )));
    }
    Ok(())
}

/// Opens an existing file read-only with `O_NOFOLLOW` on Unix and refuses non-regular files.
pub fn open_read_nofollow(path: &Path) -> Result<File, CoreError> {
    ensure_no_symlink_components(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| map_nofollow_err(path, e))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CoreError::UnsafePath(format!(
            "non-regular file refused: {}",
            path.display()
        )));
    }
    Ok(file)
}

/// Reads all bytes from a regular file while refusing symlinks.
pub fn read_bytes_nofollow(path: &Path) -> Result<Vec<u8>, CoreError> {
    let mut file = open_read_nofollow(path)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Opens or creates an append-only `0600` file with `O_NOFOLLOW` on Unix.
pub fn open_append_0600_nofollow(path: &Path) -> Result<File, CoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_secure_dir(parent)?;
        }
    }
    ensure_no_symlink_components(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| map_nofollow_err(path, e))?;
    if !file.metadata()?.is_file() {
        return Err(CoreError::UnsafePath(format!(
            "non-regular file refused: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Atomically writes `data` to `path` with strict `0600` permissions and zero symlink traversal.
pub fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<(), CoreError> {
    let parent = path.parent().ok_or_else(|| {
        CoreError::UnsafePath(format!("missing parent directory for {}", path.display()))
    })?;
    if !parent.as_os_str().is_empty() {
        ensure_secure_dir(parent)?;
    }
    ensure_no_symlink_components(path)?;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("blob");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut tmp_file = opts
        .open(&tmp_path)
        .map_err(|e| map_nofollow_err(&tmp_path, e))?;
    let write_res = (|| -> Result<(), CoreError> {
        #[cfg(unix)]
        tmp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        drop(tmp_file);

        // Re-check destination is not a symlink right before rename.
        if let Ok(dest_meta) = fs::symlink_metadata(path) {
            if dest_meta.file_type().is_symlink() {
                return Err(CoreError::SymlinkRefused(path.display().to_string()));
            }
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn map_nofollow_err(path: &Path, err: io::Error) -> CoreError {
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(libc::ELOOP) {
            return CoreError::SymlinkRefused(path.display().to_string());
        }
    }
    CoreError::Io(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn atomic_write_sets_0600_and_round_trips() {
        let tmp = TempDir::new().expect("tempdir");
        let target = tmp.path().join("nested").join("state.json");
        atomic_write_0600(&target, b"{\"ok\":true}\n").expect("atomic write");
        let got = read_bytes_nofollow(&target).expect("read back");
        assert_eq!(got, b"{\"ok\":true}\n");

        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(&target)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    #[cfg(unix)]
    fn refuses_symlink_leaf_and_symlink_parent() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let real_file = tmp.path().join("real.txt");
        fs::write(&real_file, b"orig").expect("seed");
        let sym_leaf = tmp.path().join("sym_leaf.txt");
        symlink(&real_file, &sym_leaf).expect("symlink leaf");

        let err_read = read_bytes_nofollow(&sym_leaf).unwrap_err();
        assert!(matches!(err_read, CoreError::SymlinkRefused(_)));

        let err_write = atomic_write_0600(&sym_leaf, b"overwrite").unwrap_err();
        assert!(matches!(err_write, CoreError::SymlinkRefused(_)));
        assert_eq!(fs::read(&real_file).expect("unmodified"), b"orig");

        let outside = TempDir::new().expect("outside");
        let sym_dir = tmp.path().join("sym_dir");
        symlink(outside.path(), &sym_dir).expect("symlink dir");
        let escaped = sym_dir.join("escape.txt");
        let err_parent = atomic_write_0600(&escaped, b"escape").unwrap_err();
        assert!(matches!(err_parent, CoreError::SymlinkRefused(_)));
        assert!(!outside.path().join("escape.txt").exists());
    }
}
