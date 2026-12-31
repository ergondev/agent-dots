//! Atomic `NamedTempFile` staging and POSIX permission enforcement.

use std::fs;
use std::io::Write;
use std::path::Path;

use tempfile::NamedTempFile;

use crate::{Error, Result};

/// Write `bytes` atomically to `target_path` using a sibling temporary file and `persist`.
///
/// Creates missing parent directories, applies `mode` (when specified on Unix), flushes
/// contents with `sync_all`, renames atomically into place, and fsyncs the parent directory
/// on Unix so acknowledged writes survive power failure.
pub fn atomic_write(target_path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = match target_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|source| Error::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let mut tmp = NamedTempFile::new_in(parent).map_err(|source| Error::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    tmp.write_all(bytes).map_err(|source| Error::Io {
        path: target_path.to_path_buf(),
        source,
    })?;

    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(m & 0o777);
        tmp.as_file()
            .set_permissions(perms)
            .map_err(|source| Error::Io {
                path: target_path.to_path_buf(),
                source,
            })?;
    }

    tmp.as_file().sync_all().map_err(|source| Error::Io {
        path: target_path.to_path_buf(),
        source,
    })?;

    tmp.persist(target_path).map_err(|err| Error::Io {
        path: target_path.to_path_buf(),
        source: err.error,
    })?;

    #[cfg(unix)]
    {
        let dir = fs::File::open(parent).map_err(|source| Error::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        dir.sync_all().map_err(|source| Error::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    Ok(())
}

/// Read the POSIX permission bits (`mode & 0o777`) of an existing file on Unix.
#[must_use]
pub fn read_file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}
