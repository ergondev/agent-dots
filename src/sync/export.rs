//! Credential-free deterministic export into an output directory (`agent-dots export`).
//!
//! Unlike `apply`, `export` never reads or mutates any host XDG state directory (`state.json`,
//! `generations/`, `transactions.jsonl`) and never resolves live `secret://` values.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::adapter::{PlannedFile, extract_planned_mode};
use crate::ir::ResolvedConfig;
use crate::lint::LintRunner;
use crate::secrets::{SECRET_SCHEME, extract_refs_from_str, redact_for_diff};
use crate::sync::{atomic_write, collect_private_url_patterns};
use crate::{Error, Result, sha256_hex};

/// Options controlling a credential-free [`run_export`] operation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportOptions {
    /// Destination directory where exported files are written.
    pub out_dir: PathBuf,
    /// When `true`, replace `secret://...` tokens with opaque `<redacted:secret://...>`
    /// placeholders instead of rejecting the export.
    pub redact_secrets: bool,
    /// Optional base directory for resolving relative Markdown links during linting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_dir: Option<PathBuf>,
    /// Additional disallowed private URL patterns checked on public-tagged nodes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_url_patterns: Vec<String>,
}

/// Deterministic metadata entry for a single exported file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedFileEntry {
    /// Output path relative to [`ExportReport::out_dir`] using forward slashes.
    pub path: String,
    /// Lowercase hex SHA-256 digest of the exported file bytes.
    pub sha256: String,
    /// File size in bytes.
    pub size_bytes: usize,
    /// POSIX permission bits (`mode & 0o777`) applied to the exported file, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Number of `secret://` references redacted in this file.
    pub redacted_secret_count: usize,
}

/// Aggregated report returned by [`run_export`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReport {
    /// Resolved target node identifier.
    pub target_node: String,
    /// Output directory where files were written.
    pub out_dir: PathBuf,
    /// Lexicographically sorted list of exported files and their hashes.
    pub files: Vec<ExportedFileEntry>,
    /// Total number of `secret://` references redacted across all exported files.
    pub redacted_secret_count: usize,
    /// Deterministic SHA-256 digest over the sorted `(path, mode, sha256)` manifest entries.
    pub manifest_sha256: String,
}

/// Prepared file waiting to be written once all lint and secret checks pass.
struct PreparedExport {
    rel_key: String,
    dest_path: PathBuf,
    bytes: Vec<u8>,
    sha256: String,
    mode: Option<u32>,
    redacted_secret_count: usize,
}

/// Run a credential-free, deterministic export of `planned` files into `options.out_dir`.
///
/// Guarantees:
/// 1. Runs [`LintRunner::enforce`] (exit code `5` on failure) **before** creating or writing files.
/// 2. **Never** reads or mutates any host XDG state directory (`state.json`).
/// 3. **Never** resolves live `secret://` values. Files containing `secret://` references are
///    rejected with [`Error::PolicyViolation`] unless `options.redact_secrets` is `true`, in
///    which case each token is rendered as `<redacted:secret://...>`.
/// 4. Sorts entries lexicographically by normalized relative path, preserves declared POSIX modes
///    (including executable bits on Unix), computes per-file SHA-256 hashes, and returns an overall
///    deterministic `manifest_sha256` digest suitable for OCI layering.
pub fn run_export(
    ir: &ResolvedConfig,
    planned: &[PlannedFile],
    options: &ExportOptions,
) -> Result<ExportReport> {
    // 1. Enforce lint gate before touching disk.
    let mut lint_runner = LintRunner::new().with_disallowed_private_urls(
        collect_private_url_patterns(ir, &options.private_url_patterns),
    );
    if let Some(dir) = &options.config_dir {
        lint_runner = lint_runner.with_base_dir(dir);
    }
    lint_runner.enforce(ir)?;

    // 2. Prepare, validate secret references, and normalize paths before writing anything.
    let mut prepared = Vec::with_capacity(planned.len());
    for file in planned {
        let rel_path = relative_export_path(&options.out_dir, &file.path)?;
        let rel_key = normalize_rel_key(&rel_path);
        let dest_path = options.out_dir.join(&rel_path);
        let mode = extract_planned_mode(file).map(|m| m & 0o777);

        let (bytes, redacted_count) =
            prepare_bytes(&rel_key, &file.content, options.redact_secrets)?;
        let sha256 = sha256_hex(&bytes);

        prepared.push(PreparedExport {
            rel_key,
            dest_path,
            bytes,
            sha256,
            mode,
            redacted_secret_count: redacted_count,
        });
    }

    // 3. Sort deterministically by normalized relative path.
    prepared.sort_by(|a, b| a.rel_key.cmp(&b.rel_key));

    // Reject duplicate destination paths to guarantee deterministic output.
    for pair in prepared.windows(2) {
        if pair[0].rel_key == pair[1].rel_key {
            return Err(Error::PolicyViolation(format!(
                "duplicate export path detected: {}",
                pair[0].rel_key
            )));
        }
    }

    // 4. Write all prepared files atomically with declared POSIX modes.
    fs::create_dir_all(&options.out_dir).map_err(|source| Error::Io {
        path: options.out_dir.clone(),
        source,
    })?;

    let mut files = Vec::with_capacity(prepared.len());
    let mut total_redacted = 0usize;

    for item in &prepared {
        atomic_write(&item.dest_path, &item.bytes, item.mode)?;
        total_redacted += item.redacted_secret_count;
        files.push(ExportedFileEntry {
            path: item.rel_key.clone(),
            sha256: item.sha256.clone(),
            size_bytes: item.bytes.len(),
            mode: item.mode,
            redacted_secret_count: item.redacted_secret_count,
        });
    }

    let manifest_sha256 = compute_manifest_sha256(&files);

    Ok(ExportReport {
        target_node: ir.target_node.clone(),
        out_dir: options.out_dir.clone(),
        files,
        redacted_secret_count: total_redacted,
        manifest_sha256,
    })
}

/// Compute a deterministic SHA-256 digest over sorted [`ExportedFileEntry`] rows.
///
/// Each line has the format `<path>\0<mode-or-dash>\0<sha256>\n`.
#[must_use]
pub fn compute_manifest_sha256(entries: &[ExportedFileEntry]) -> String {
    let mut sorted: Vec<&ExportedFileEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));

    let mut canonical = String::new();
    for entry in sorted {
        canonical.push_str(&entry.path);
        canonical.push('\0');
        match entry.mode {
            Some(mode) => {
                canonical.push_str(&format!("{mode:04o}"));
            }
            None => canonical.push('-'),
        }
        canonical.push('\0');
        canonical.push_str(&entry.sha256);
        canonical.push('\n');
    }
    sha256_hex(canonical.as_bytes())
}

fn prepare_bytes(rel_key: &str, content: &[u8], redact_secrets: bool) -> Result<(Vec<u8>, usize)> {
    let Ok(text) = std::str::from_utf8(content) else {
        // Non-UTF-8 binary bundle asset: verify it does not contain raw `secret://` bytes.
        if contains_bytes(content, SECRET_SCHEME.as_bytes()) {
            return Err(Error::PolicyViolation(format!(
                "export rejected binary file '{rel_key}' containing '{SECRET_SCHEME}' reference"
            )));
        }
        return Ok((content.to_vec(), 0));
    };

    if !text.contains(SECRET_SCHEME) {
        return Ok((content.to_vec(), 0));
    }

    let refs = extract_refs_from_str(text)?;
    if refs.is_empty() {
        return Ok((content.to_vec(), 0));
    }

    if !redact_secrets {
        return Err(Error::PolicyViolation(format!(
            "export rejected '{rel_key}': contains {} unresolved '{SECRET_SCHEME}' reference(s) (pass --redact-secrets to emit opaque placeholders)",
            refs.len()
        )));
    }

    let redacted = redact_for_diff(text)?;
    Ok((redacted.into_bytes(), refs.len()))
}

fn relative_export_path(out_dir: &Path, planned_path: &Path) -> Result<PathBuf> {
    if !planned_path.is_absolute() {
        return Ok(planned_path.to_path_buf());
    }
    if let Ok(stripped) = planned_path.strip_prefix(out_dir) {
        return Ok(stripped.to_path_buf());
    }
    if let (Ok(canon_out), Ok(canon_planned)) =
        (fs::canonicalize(out_dir), fs::canonicalize(planned_path))
        && let Ok(stripped) = canon_planned.strip_prefix(&canon_out)
    {
        return Ok(stripped.to_path_buf());
    }
    Err(Error::TrustBoundary(format!(
        "exported file '{}' escapes output directory '{}'",
        planned_path.display(),
        out_dir.display()
    )))
}

fn normalize_rel_key(path: &Path) -> String {
    let parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
