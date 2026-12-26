//! Secret-safe structured JSON audit logging for the MCP server.
//!
//! Audit records never contain raw bearer tokens, token SHA-256 digests, URL credentials,
//! or unbounded caller-supplied strings.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::mcp::auth::{McpPrincipal, McpTrustZone};
use crate::store::sanitize_url_userinfo;

/// Maximum length in Unicode scalar values for caller-influenced audit fields.
pub const MAX_AUDIT_FIELD_LEN: usize = 256;

/// Maximum number of raw input bytes inspected before sanitization (prevents CPU DoS on huge inputs).
const MAX_AUDIT_INPUT_BYTES: usize = 4096;

/// Known secret token prefixes scrubbed from audit fields.
const AUDIT_SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "sk-",
    "AKIA",
    "xoxb-",
    "xoxp-",
];

/// Sanitize and bound a string before writing it into an [`McpAuditRecord`].
///
/// Caps raw input length first (preventing CPU DoS on large fields), strips control characters,
/// removes URL userinfo, redacts `Bearer <token>` values, scrubs known secret token prefixes and
/// 64-character hex digests, and truncates to [`MAX_AUDIT_FIELD_LEN`].
#[must_use]
pub fn sanitize_audit_field(raw: &str) -> String {
    let bounded = if raw.len() > MAX_AUDIT_INPUT_BYTES {
        let mut end = MAX_AUDIT_INPUT_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    // Replace ASCII control characters (including CR/LF/NUL) with spaces.
    let cleaned: String = bounded
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let without_userinfo = sanitize_url_userinfo(&cleaned);
    let without_bearer = redact_bearer_substrings(&without_userinfo);
    let without_tokens = redact_known_secret_substrings(&without_bearer);
    let without_digests = redact_hex_digests(&without_tokens);
    truncate_chars(&without_digests, MAX_AUDIT_FIELD_LEN)
}

fn redact_bearer_substrings(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let bytes = input.as_bytes();
    while cursor < input.len() {
        if bytes[cursor..].len() >= 7
            && bytes[cursor..cursor + 6].eq_ignore_ascii_case(b"bearer")
            && bytes[cursor + 6].is_ascii_whitespace()
        {
            out.push_str("Bearer <redacted>");
            cursor += 6;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            while cursor < bytes.len() && !bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
        } else {
            let Some(ch) = input[cursor..].chars().next() else {
                break;
            };
            out.push(ch);
            cursor += ch.len_utf8();
        }
    }
    out
}

fn redact_known_secret_substrings(input: &str) -> String {
    let mut current = input.to_owned();
    for prefix in AUDIT_SECRET_PREFIXES {
        let mut out = String::with_capacity(current.len());
        let mut cursor = 0usize;
        while let Some(rel) = current[cursor..].find(prefix) {
            let start = cursor + rel;
            let after_start = start + prefix.len();
            let after = &current[after_start..];
            let token_bytes: usize = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .map(char::len_utf8)
                .sum();
            if token_bytes >= 6 {
                out.push_str(&current[cursor..start]);
                out.push_str("<redacted>");
                cursor = after_start + token_bytes;
            } else {
                out.push_str(&current[cursor..after_start]);
                cursor = after_start;
            }
        }
        out.push_str(&current[cursor..]);
        current = out;
    }
    current
}

fn redact_hex_digests(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let bytes = input.as_bytes();
    while cursor < bytes.len() {
        if bytes[cursor].is_ascii_hexdigit() {
            let start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_hexdigit() {
                cursor += 1;
            }
            if cursor - start >= 64 {
                out.push_str("<redacted-hex>");
            } else {
                out.push_str(&input[start..cursor]);
            }
        } else {
            let Some(ch) = input[cursor..].chars().next() else {
                break;
            };
            out.push(ch);
            cursor += ch.len_utf8();
        }
    }
    out
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    let mut iter = input.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        match iter.next() {
            Some(c) => out.push(c),
            None => return out,
        }
    }
    if iter.next().is_some() {
        // Reserve 3 chars for ellipsis within max_chars.
        while out.chars().count() > max_chars.saturating_sub(3) {
            out.pop();
        }
        out.push_str("...");
    }
    out
}

/// Structured audit record emitted for every MCP HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuditRecord {
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<McpTrustZone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    pub status_code: u16,
    pub duration_ms: u64,
}

impl McpAuditRecord {
    /// Construct a new [`McpAuditRecord`] stamped with the current UTC epoch milliseconds.
    #[must_use]
    pub fn new(
        principal: Option<&McpPrincipal>,
        method: impl Into<String>,
        decision: impl Into<String>,
        status_code: u16,
        duration_ms: u64,
    ) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);

        let method_raw = method.into();
        let decision_raw = decision.into();

        Self {
            timestamp_ms,
            token_id: principal.map(|p| sanitize_audit_field(&p.token_id)),
            trust_zone: principal.map(|p| p.trust_zone),
            org: principal.map(|p| sanitize_audit_field(&p.org)),
            workspace: principal.map(|p| sanitize_audit_field(&p.workspace)),
            pod: principal.and_then(|p| p.pod.as_deref().map(sanitize_audit_field)),
            agent: principal.map(|p| sanitize_audit_field(&p.agent)),
            method: sanitize_audit_field(&method_raw),
            tool: None,
            target: None,
            decision: sanitize_audit_field(&decision_raw),
            matched_rule: None,
            status_code,
            duration_ms,
        }
    }

    /// Attach sanitized tool name.
    #[must_use]
    pub fn with_tool(mut self, tool: Option<String>) -> Self {
        self.tool = tool.map(|t| sanitize_audit_field(&t));
        self
    }

    /// Attach sanitized ACL target scope.
    #[must_use]
    pub fn with_target(mut self, target: Option<String>) -> Self {
        self.target = target.map(|t| sanitize_audit_field(&t));
        self
    }

    /// Attach sanitized matched ACL rule ID.
    #[must_use]
    pub fn with_matched_rule(mut self, matched_rule: Option<String>) -> Self {
        self.matched_rule = matched_rule.map(|r| sanitize_audit_field(&r));
        self
    }
}

/// Sink receiving structured [`McpAuditRecord`] events.
pub trait AuditSink: Send + Sync {
    fn record(&self, entry: &McpAuditRecord);
}

/// Audit sink writing compact JSON lines to stderr.
#[derive(Debug, Default)]
pub struct StderrAuditSink;

impl AuditSink for StderrAuditSink {
    fn record(&self, entry: &McpAuditRecord) {
        if let Ok(line) = serde_json::to_string(entry) {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "{line}");
        }
    }
}

/// Audit sink appending compact JSON lines to a file.
#[derive(Debug)]
pub struct FileAuditSink {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileAuditSink {
    /// Create a new [`FileAuditSink`] appending to `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, entry: &McpAuditRecord) {
        let Ok(_guard) = self.lock.lock() else {
            return;
        };
        let Ok(line) = serde_json::to_string(entry) else {
            return;
        };
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Thread-safe in-memory audit sink for tests and embedded callers.
#[derive(Debug, Default, Clone)]
pub struct MemoryAuditSink {
    entries: Arc<Mutex<Vec<McpAuditRecord>>>,
}

impl MemoryAuditSink {
    /// Create an empty [`MemoryAuditSink`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a snapshot of all recorded audit entries.
    #[must_use]
    pub fn entries(&self) -> Vec<McpAuditRecord> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, entry: &McpAuditRecord) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.push(entry.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_audit_field_redacts_secrets_and_caps_length() {
        assert!(!sanitize_audit_field("layer:ghp_z9z9z9z9z9z9z9z9z9z9z9z9").contains("ghp_z9"));
        assert!(!sanitize_audit_field("Authorization: Bearer secret123").contains("secret123"));
        assert!(
            !sanitize_audit_field("https://user:SuperSecret@git.example/repo.git")
                .contains("SuperSecret")
        );
        let hex64 = "a".repeat(64);
        assert!(!sanitize_audit_field(&hex64).contains(&hex64));

        let long = "x".repeat(500);
        let capped = sanitize_audit_field(&long);
        assert!(capped.chars().count() <= MAX_AUDIT_FIELD_LEN);
        assert!(capped.ends_with("..."));
    }
}
