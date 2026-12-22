//! Markdown internal link integrity validator.

use std::collections::BTreeSet;
use std::path::Path;

use crate::ir::ResolvedConfig;

use super::{LintDiagnostic, LintSeverity};

/// Check internal relative Markdown links across all instruction sections in `config`.
///
/// When `base_dir` is `Some`, relative file targets are resolved against it.
/// External URLs (`http://`, `https://`, `mailto:`, `file://`, etc.) are skipped.
#[must_use]
pub fn check_links(config: &ResolvedConfig, base_dir: Option<&Path>) -> Vec<LintDiagnostic> {
    let mut diagnostics = Vec::new();
    for section in &config.instructions {
        let target = format!("instructions.{}", section.id);
        let full = match &section.heading {
            Some(heading) => format!("{heading}\n{}", section.content),
            None => section.content.clone(),
        };
        diagnostics.extend(check_markdown_links(&full, &target, base_dir));
    }
    diagnostics
}

/// Scan a single Markdown document for broken internal links and `#anchor` headings.
#[must_use]
pub fn check_markdown_links(
    markdown: &str,
    target: &str,
    base_dir: Option<&Path>,
) -> Vec<LintDiagnostic> {
    let mut diagnostics = Vec::new();
    let local_anchors = extract_heading_anchors(markdown);

    for raw_link in extract_markdown_links(markdown) {
        let link = raw_link.trim();
        if link.is_empty() || is_external_scheme(link) {
            continue;
        }

        if let Some(anchor) = link.strip_prefix('#') {
            let slug = slugify_heading(anchor);
            if !slug.is_empty() && !local_anchors.contains(&slug) {
                diagnostics.push(LintDiagnostic::new(
                    LintSeverity::Error,
                    "links/broken-anchor",
                    target,
                    format!("broken Markdown anchor '#{anchor}' in '{target}'"),
                ));
            }
            continue;
        }

        let (file_part, anchor_part) = match link.split_once('#') {
            Some((f, a)) => (f, Some(a)),
            None => (link, None),
        };

        let Some(root) = base_dir else {
            continue;
        };

        let resolved = root.join(file_part);
        if !resolved.exists() {
            diagnostics.push(LintDiagnostic::new(
                LintSeverity::Error,
                "links/broken-file",
                target,
                format!(
                    "broken Markdown link '{link}' (resolved to {})",
                    resolved.display()
                ),
            ));
            continue;
        }

        if let Some(anchor) = anchor_part
            && !anchor.is_empty()
            && resolved.is_file()
            && let Ok(content) = std::fs::read_to_string(&resolved)
        {
            let target_anchors = extract_heading_anchors(&content);
            let slug = slugify_heading(anchor);
            if !slug.is_empty() && !target_anchors.contains(&slug) {
                diagnostics.push(LintDiagnostic::new(
                    LintSeverity::Error,
                    "links/broken-anchor",
                    target,
                    format!(
                        "broken Markdown anchor '#{anchor}' in linked file '{}'",
                        resolved.display()
                    ),
                ));
            }
        }
    }

    diagnostics
}

fn is_external_scheme(link: &str) -> bool {
    let lower = link.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("file://")
        || lower.starts_with("conversation://")
        || lower.starts_with("secret://")
}

/// Extract `[text](url)` link targets, ignoring fenced code blocks and images `![alt](url)`.
fn extract_markdown_links(markdown: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut in_fence = false;

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'[' {
                // Skip Markdown images `![alt](url)`.
                if i > 0 && bytes[i - 1] == b'!' {
                    i += 1;
                    continue;
                }
                if let Some(close_bracket) = line[i + 1..].find(']') {
                    let after_bracket = i + 1 + close_bracket + 1;
                    if after_bracket < bytes.len()
                        && bytes[after_bracket] == b'('
                        && let Some(close_paren) = line[after_bracket + 1..].find(')')
                    {
                        let raw_target = &line[after_bracket + 1..after_bracket + 1 + close_paren];
                        // Strip optional title: `path.md "title"` -> `path.md`.
                        let clean = raw_target.split_whitespace().next().unwrap_or_default();
                        if !clean.is_empty() {
                            links.push(clean.to_owned());
                        }
                        i = after_bracket + 1 + close_paren + 1;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }

    links
}

/// Collect GitHub-style heading anchor slugs from a Markdown document.
fn extract_heading_anchors(markdown: &str) -> BTreeSet<String> {
    let mut anchors = BTreeSet::new();
    let mut in_fence = false;

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if trimmed.starts_with('#') {
            let text = trimmed.trim_start_matches('#').trim();
            if !text.is_empty() {
                anchors.insert(slugify_heading(text));
            }
        }
    }

    anchors
}

fn slugify_heading(heading: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in heading.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch.is_whitespace() || ch == '-' || ch == '_') && !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}
