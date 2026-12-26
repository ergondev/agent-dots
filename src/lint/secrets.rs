//! Fail-closed literal-secret leak guard and private URL pattern validator.

use crate::frontend::{EnvValue, ScalarValue, TrustZone};
use crate::ir::ResolvedConfig;
use crate::secrets::{SECRET_SCHEME, SecretRef};

use super::{LintDiagnostic, LintSeverity};

/// Known secret token prefixes that must never appear as literals in tracked config.
const KNOWN_SECRET_PREFIXES: &[(&str, &str)] = &[
    ("ghp_", "GitHub personal access token"),
    ("gho_", "GitHub OAuth token"),
    ("ghs_", "GitHub installation token"),
    ("github_pat_", "GitHub fine-grained token"),
    ("sk-", "API secret key"),
    ("AKIA", "AWS access key ID"),
    ("xoxb-", "Slack bot token"),
    ("xoxp-", "Slack user token"),
];

/// Scan resolved settings, MCP env values, dotfiles, and instructions for literal secrets.
///
/// Opaque `secret://store/key` references are always allowed.
#[must_use]
pub fn check_secrets(
    config: &ResolvedConfig,
    disallowed_private_urls: &[String],
) -> Vec<LintDiagnostic> {
    let mut diagnostics = Vec::new();
    let is_public = config.trust_zone == TrustZone::RepoTracked
        || config.settings.get("visibility").is_some_and(
            |v| matches!(v, ScalarValue::String(s) if s.eq_ignore_ascii_case("public")),
        );

    for (key, value) in &config.settings {
        if let ScalarValue::String(s) = value {
            let target = format!("settings.{key}");
            scan_string(
                s,
                &target,
                is_public,
                disallowed_private_urls,
                &mut diagnostics,
            );
        }
    }

    for (name, server) in &config.mcp_servers {
        for (env_key, env_val) in &server.env {
            if let EnvValue::Literal(s) = env_val {
                let target = format!("mcp_servers.{name}.env.{env_key}");
                scan_string(
                    s,
                    &target,
                    is_public,
                    disallowed_private_urls,
                    &mut diagnostics,
                );
            }
        }
    }

    for (name, dotfile) in &config.dotfiles {
        if let Some(content) = &dotfile.content {
            let target = format!("dotfiles.{name}.content");
            scan_string(
                content,
                &target,
                is_public,
                disallowed_private_urls,
                &mut diagnostics,
            );
        }
    }

    for section in &config.instructions {
        let target = format!("instructions.{}", section.id);
        scan_string(
            &section.content,
            &target,
            is_public,
            disallowed_private_urls,
            &mut diagnostics,
        );
    }

    diagnostics
}

/// Scan arbitrary text (such as harvested local edits) for literal secrets.
///
/// Opaque `secret://store/key` references are always allowed.
#[must_use]
pub fn scan_text_for_secrets(value: &str, target: &str) -> Vec<LintDiagnostic> {
    let mut diagnostics = Vec::new();
    scan_string(value, target, false, &[], &mut diagnostics);
    diagnostics
}

/// Replace only valid `secret://<backend>/<key>` tokens with a single space while preserving
/// all surrounding lines and text so embedded literal secrets or private URLs are still scanned.
///
/// Key characters are strictly restricted to `[A-Za-z0-9_./-]` so joined tokens such as
/// `secret://env/X:ghp_...` or `secret://env/X&t=ghp_...` cannot hide a literal secret behind a
/// reference. Any reference whose key itself contains a known secret token prefix (for example
/// `secret://env/ghp_...`) is left unmasked so the secret scanner rejects it.
fn mask_secret_refs(value: &str) -> String {
    if !value.contains(SECRET_SCHEME) {
        return value.to_owned();
    }

    let mut out = String::with_capacity(value.len());
    let mut cursor = 0usize;

    while let Some(rel_start) = value[cursor..].find(SECRET_SCHEME) {
        let start = cursor + rel_start;
        out.push_str(&value[cursor..start]);

        let after_scheme = &value[start + SECRET_SCHEME.len()..];
        let body_len = after_scheme
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')))
            .unwrap_or(after_scheme.len());
        let end = SECRET_SCHEME.len() + body_len;
        let token = &value[start..start + end];
        let should_mask = SecretRef::parse(token).is_ok_and(|parsed| {
            !KNOWN_SECRET_PREFIXES
                .iter()
                .any(|(prefix, _)| contains_token_with_prefix(&parsed.key, prefix))
        });
        if should_mask {
            out.push(' ');
        } else {
            out.push_str(token);
        }
        cursor = start + end;
    }

    out.push_str(&value[cursor..]);
    out
}

fn scan_string(
    value: &str,
    target: &str,
    is_public: bool,
    disallowed_private_urls: &[String],
    diagnostics: &mut Vec<LintDiagnostic>,
) {
    // Mask only valid opaque secret:// tokens; continue scanning the rest of the text.
    let masked = mask_secret_refs(value);
    let value = masked.as_str();

    if value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
        diagnostics.push(LintDiagnostic::new(
            LintSeverity::Error,
            "secrets/private-key",
            target,
            format!(
                "literal private key detected in '{target}'; use a secret:// reference instead"
            ),
        ));
    }

    for (prefix, label) in KNOWN_SECRET_PREFIXES {
        if contains_token_with_prefix(value, prefix) {
            diagnostics.push(LintDiagnostic::new(
                LintSeverity::Error,
                "secrets/literal-token",
                target,
                format!(
                    "possible literal {label} ({prefix}...) detected in '{target}'; use a secret:// reference instead"
                ),
            ));
            break;
        }
    }

    if is_public {
        for pattern in disallowed_private_urls {
            if !pattern.is_empty() && value.contains(pattern.as_str()) {
                diagnostics.push(LintDiagnostic::new(
                    LintSeverity::Error,
                    "secrets/private-url",
                    target,
                    format!("disallowed private URL pattern '{pattern}' found in public-tagged '{target}'"),
                ));
            }
        }
    }
}

/// Return `true` if `value` contains a token starting with `prefix` followed by
/// at least 8 token-like characters (avoiding false positives on prose like `sk-`).
fn contains_token_with_prefix(value: &str, prefix: &str) -> bool {
    let mut search_from = 0;
    while let Some(offset) = value[search_from..].find(prefix) {
        let start = search_from + offset;
        let preceded_by_boundary = start == 0
            || !value[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if preceded_by_boundary {
            let after = &value[start + prefix.len()..];
            let token_len = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if token_len >= 8 {
                return true;
            }
        }
        search_from = start + prefix.len();
    }
    false
}
