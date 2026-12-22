//! Generic dotfile projection for `ir.dotfiles` entries.

use std::path::PathBuf;

use crate::adapter::{FileFormat, PlannedFile};
use crate::frontend::TrustZone;
use crate::ir::ResolvedConfig;
use crate::secrets::trust::validate_no_symlink_escape;
use crate::{Error, Result};

/// Project all `ir.dotfiles` entries into [`PlannedFile`]s rooted at `target_dir`.
///
/// Each entry must have resolved `content` (inline or loaded from `source_path`).
/// Configured POSIX file modes (for example `"0644"` or `"0600"`) are parsed as octal.
/// Target paths are checked against symlink escape outside `target_dir`.
pub fn project_dotfiles(
    ir: &ResolvedConfig,
    target_dir: &std::path::Path,
) -> Result<Vec<PlannedFile>> {
    let mut planned = Vec::with_capacity(ir.dotfiles.len());

    for (name, spec) in &ir.dotfiles {
        let Some(content) = &spec.content else {
            return Err(Error::PolicyViolation(format!(
                "dotfile '{name}' has no resolved content"
            )));
        };

        let raw_target = PathBuf::from(&spec.target);
        let full_path = if raw_target.is_absolute() {
            raw_target
        } else {
            target_dir.join(raw_target)
        };

        // Ensure the target path does not escape target_dir through symlinks or `..`.
        let _ = validate_no_symlink_escape(target_dir, &full_path)?;

        let mode = match &spec.mode {
            Some(mode_str) => Some(parse_octal_mode(name, mode_str)?),
            None => None,
        };

        let trust_zone = spec.trust_zone.unwrap_or(ir.trust_zone);
        if ir.trust_zone == TrustZone::RepoTracked && trust_zone == TrustZone::HostTrusted {
            return Err(Error::TrustBoundary(format!(
                "public node '{}' cannot declare host-trusted dotfile '{name}'",
                ir.target_node
            )));
        }

        let format = infer_format(&full_path);
        planned.push(PlannedFile {
            path: full_path,
            content: content.as_bytes().to_vec(),
            format,
            allow_symlink: false,
            warnings: mode
                .map(|m| vec![format!("mode:{m:04o}")])
                .unwrap_or_default(),
        });
    }

    Ok(planned)
}

/// Extract an optional POSIX octal mode previously encoded into `PlannedFile::warnings`.
#[must_use]
pub fn extract_planned_mode(file: &PlannedFile) -> Option<u32> {
    file.warnings.iter().find_map(|w| {
        let rest = w.strip_prefix("mode:")?;
        u32::from_str_radix(rest, 8).ok()
    })
}

fn parse_octal_mode(name: &str, raw: &str) -> Result<u32> {
    let trimmed = raw.trim();
    let digits = trimmed.strip_prefix("0o").unwrap_or(trimmed);
    u32::from_str_radix(digits, 8).map_err(|_| {
        Error::PolicyViolation(format!(
            "invalid POSIX mode '{raw}' for dotfile '{name}' (expected octal like '0644' or '0600')"
        ))
    })
}

fn infer_format(path: &std::path::Path) -> FileFormat {
    match path.extension().and_then(|e| e.to_str()) {
        Some("json") => FileFormat::Json,
        Some("toml") => FileFormat::Toml,
        _ => FileFormat::Markdown,
    }
}
