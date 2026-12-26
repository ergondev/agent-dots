//! Unified diff renderer with Phase-1 opaque secret redaction.

use std::fmt::Write as _;
use std::path::Path;

use crate::Result;
use crate::lint::LintSeverity;
use crate::lint::secrets::scan_text_for_secrets;
use crate::secrets::{SECRET_SCHEME, redact_for_diff};

/// Safe summary emitted when diffing a live file that may hold resolved secret values.
pub const REDACTED_SECRET_DIFF_SUMMARY: &str = "[redacted: file contains secret references]";

/// Render a unified diff between `live` (before) and `target` (after) with secret redaction.
///
/// Any `secret://...` tokens in `target` are replaced with `<redacted:secret://...>` before
/// generating the diff so resolved secret values never appear in output. When a live file already
/// exists on disk and either `target` or `live` contains secret references (or `live` contains
/// literal secret patterns), live file lines are never emitted in the diff.
pub fn render_unified_diff(
    path: &Path,
    live: Option<&[u8]>,
    target: &[u8],
) -> Result<Option<String>> {
    let before_raw = match live {
        Some(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        None => String::new(),
    };
    let after_raw = String::from_utf8_lossy(target);
    let after_redacted = redact_for_diff(&after_raw)?;

    if live.is_some() && before_raw == after_redacted {
        return Ok(None);
    }

    let display_path = path.display();
    let target_has_secrets = after_raw.contains(SECRET_SCHEME);
    let live_has_secret_risk = live.is_some()
        && (target_has_secrets
            || before_raw.contains(SECRET_SCHEME)
            || scan_text_for_secrets(&before_raw, &display_path.to_string())
                .iter()
                .any(|d| d.severity == LintSeverity::Error));

    if live_has_secret_risk {
        let mut out = String::new();
        let _ = writeln!(out, "--- a/{display_path}");
        let _ = writeln!(out, "+++ b/{display_path}");
        let _ = writeln!(out, "{REDACTED_SECRET_DIFF_SUMMARY}");
        return Ok(Some(out));
    }

    let before_lines: Vec<&str> = before_raw.lines().collect();
    let after_lines: Vec<&str> = after_redacted.lines().collect();

    let mut out = String::new();
    let _ = writeln!(out, "--- a/{display_path}");
    let _ = writeln!(out, "+++ b/{display_path}");
    let _ = writeln!(
        out,
        "@@ -1,{} +1,{} @@",
        before_lines.len(),
        after_lines.len()
    );

    for line in &before_lines {
        if !after_lines.contains(line) {
            let _ = writeln!(out, "-{line}");
        } else {
            let _ = writeln!(out, " {line}");
        }
    }
    for line in &after_lines {
        if !before_lines.contains(line) {
            let _ = writeln!(out, "+{line}");
        }
    }

    Ok(Some(out))
}
