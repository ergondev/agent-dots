//! Trust-boundary enforcement for secret-bearing outputs and target paths.

use std::path::{Component, Path, PathBuf};

use crate::frontend::TrustZone;
use crate::{Error, Result};

/// Required POSIX mode for any output containing resolved secrets.
pub const SECRET_FILE_MODE: u32 = 0o600;

/// Enforce `0600` file permissions when `contains_secrets` is `true`.
///
/// If `contains_secrets` is `false`, returns `declared_mode` unchanged.
#[must_use]
pub const fn requires_secret_mode(
    contains_secrets: bool,
    declared_mode: Option<u32>,
) -> Option<u32> {
    if contains_secrets {
        Some(SECRET_FILE_MODE)
    } else {
        declared_mode
    }
}

/// Validate that a file mode is safe for secret-bearing content (must be `0600`).
pub fn validate_secret_mode(path: &Path, mode: u32, contains_secrets: bool) -> Result<()> {
    if contains_secrets && (mode & 0o777) != SECRET_FILE_MODE {
        return Err(Error::TrustBoundary(format!(
            "secret-bearing file '{}' must use mode {:04o}, got {:04o}",
            path.display(),
            SECRET_FILE_MODE,
            mode & 0o777
        )));
    }
    Ok(())
}

/// Validate that `target_path` and its existing parent directories do not escape `allowed_root`
/// via symlinks or `..` traversal.
pub fn validate_no_symlink_escape(allowed_root: &Path, target_path: &Path) -> Result<PathBuf> {
    let canonical_root = std::fs::canonicalize(allowed_root).map_err(|err| Error::Io {
        path: allowed_root.to_path_buf(),
        source: err,
    })?;

    // Reject parent-directory traversal components in relative targets.
    if target_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(Error::TrustBoundary(format!(
            "target path '{}' contains parent traversal ('..')",
            target_path.display()
        )));
    }

    let candidate = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        canonical_root.join(target_path)
    };

    // Walk up until we find an existing ancestor to canonicalize, collecting trailing components.
    let mut existing = candidate.as_path();
    let mut missing = Vec::new();
    while !existing.exists() && !existing.is_symlink() {
        let Some(name) = existing.file_name() else {
            break;
        };
        missing.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }

    // If the target itself is a symlink, reject it explicitly per RFC ("no symlinks for compiled outputs").
    if candidate.is_symlink() {
        return Err(Error::TrustBoundary(format!(
            "target path '{}' is a symlink; compiled outputs must be regular files",
            target_path.display()
        )));
    }

    let canonical_existing = std::fs::canonicalize(existing).map_err(|err| Error::Io {
        path: existing.to_path_buf(),
        source: err,
    })?;

    if !canonical_existing.starts_with(&canonical_root) {
        return Err(Error::TrustBoundary(format!(
            "target path '{}' escapes allowed root '{}' via symlink",
            target_path.display(),
            canonical_root.display()
        )));
    }

    let mut resolved = canonical_existing;
    for part in missing.into_iter().rev() {
        resolved.push(part);
    }

    Ok(resolved)
}

/// Reject private overlay leaks into public-tagged (`RepoTracked`) targets.
pub fn validate_overlay_boundary(
    overlay_is_private: bool,
    target_zone: TrustZone,
    target_label: &str,
) -> Result<()> {
    if overlay_is_private && target_zone == TrustZone::RepoTracked {
        return Err(Error::TrustBoundary(format!(
            "private overlay cannot be projected into repo-tracked target '{target_label}'"
        )));
    }
    Ok(())
}
