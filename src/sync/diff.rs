//! Unified diff renderer with Phase-1 opaque secret redaction.

use std::fmt::Write as _;
use std::path::Path;

use crate::Result;
use crate::secrets::redact_for_diff;

/// Render a unified diff between `live` (before) and `target` (after) with secret redaction.
///
/// Any `secret://...` tokens in `target` are replaced with `<redacted:secret://...>` before
/// generating the diff so resolved secret values never appear in output.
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

    let before_lines: Vec<&str> = before_raw.lines().collect();
    let after_lines: Vec<&str> = after_redacted.lines().collect();

    let display_path = path.display();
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
