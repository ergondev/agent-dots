//! Bearer token authentication and principal extraction for the MCP server.

use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{Error, Result, sha256_hex};

/// Trust zone assigned to an authenticated MCP caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTrustZone {
    InClusterPod,
    InternalService,
    ExternalAgent,
}

impl McpTrustZone {
    /// Return the canonical `snake_case` string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InClusterPod => "in_cluster_pod",
            Self::InternalService => "internal_service",
            Self::ExternalAgent => "external_agent",
        }
    }
}

impl fmt::Display for McpTrustZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authenticated caller identity bound strictly to a server-side token record.
///
/// Identity fields are never read from caller-supplied HTTP headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPrincipal {
    pub token_id: String,
    pub trust_zone: McpTrustZone,
    pub org: String,
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    pub agent: String,
}

impl McpPrincipal {
    /// Validate that all required identity fields are non-empty, have no surrounding
    /// whitespace, and do not use reserved values.
    pub fn validate(&self) -> Result<()> {
        if self.token_id.trim().is_empty() {
            return Err(Error::Mcp("principal token_id must not be empty".into()));
        }
        if self.token_id.trim() != self.token_id {
            return Err(Error::Mcp(format!(
                "principal token_id '{}' must not have surrounding whitespace",
                self.token_id
            )));
        }
        validate_principal_field(&self.token_id, "org", &self.org)?;
        validate_principal_field(&self.token_id, "workspace", &self.workspace)?;
        validate_principal_field(&self.token_id, "agent", &self.agent)?;
        if let Some(pod) = &self.pod {
            validate_principal_field(&self.token_id, "pod", pod)?;
            if pod.eq_ignore_ascii_case("none") {
                return Err(Error::Mcp(format!(
                    "principal '{}' pod must not use reserved value 'none'",
                    self.token_id
                )));
            }
        }
        Ok(())
    }
}

fn validate_principal_field(token_id: &str, field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(Error::Mcp(format!(
            "principal '{token_id}' {field} must not be empty"
        )));
    }
    if value.trim() != value {
        return Err(Error::Mcp(format!(
            "principal '{token_id}' {field} must not have surrounding whitespace"
        )));
    }
    Ok(())
}

/// Server-side token record storing only the lowercase SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpTokenRecord {
    pub token_sha256_hex: String,
    pub enabled: bool,
    pub principal: McpPrincipal,
}

impl McpTokenRecord {
    /// Validate digest format and principal fields.
    pub fn validate(&self) -> Result<()> {
        if !is_valid_sha256_hex(&self.token_sha256_hex) {
            return Err(Error::Mcp(format!(
                "token record '{}' must have a 64-char lowercase hex SHA-256 digest",
                self.principal.token_id
            )));
        }
        self.principal.validate()
    }
}

/// Return `true` if `digest` is exactly 64 lowercase ASCII hexadecimal characters.
#[must_use]
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse an `Authorization: Bearer <token>` header value.
///
/// The `Bearer` scheme is matched case-insensitively. The token must be a single
/// non-empty, whitespace-free string.
#[must_use]
pub fn parse_bearer_token(header_value: &str) -> Option<&str> {
    let trimmed = header_value.trim();
    let mut parts = trimmed.split_ascii_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = parts.next()?;
    if parts.next().is_some() || token.is_empty() {
        return None;
    }
    Some(token)
}

/// Constant-time full-scan token store.
#[derive(Debug, Clone)]
pub struct TokenStore {
    records: Vec<McpTokenRecord>,
}

impl TokenStore {
    /// Build a validated [`TokenStore`] from token records.
    pub fn new(records: Vec<McpTokenRecord>) -> Result<Self> {
        let mut seen_ids = std::collections::BTreeSet::new();
        let mut seen_digests = std::collections::BTreeSet::new();
        for record in &records {
            let lowered_digest = record.token_sha256_hex.to_ascii_lowercase();
            if !lowered_digest.is_empty() && !seen_digests.insert(lowered_digest) {
                return Err(Error::Mcp(format!(
                    "duplicate token_sha256_hex digest for token_id '{}'",
                    record.principal.token_id
                )));
            }
            record.validate()?;
            if !seen_ids.insert(record.principal.token_id.as_str()) {
                return Err(Error::Mcp(format!(
                    "duplicate token_id '{}'",
                    record.principal.token_id
                )));
            }
        }
        Ok(Self { records })
    }

    /// Return the number of configured token records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Return `true` if no token records are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Authenticate an optional `Authorization` header value.
    ///
    /// Performs a full scan over all records with constant-time digest comparison
    /// so execution time does not short-circuit on matching or disabled entries.
    #[must_use]
    pub fn authenticate(&self, authorization_header: Option<&str>) -> Option<McpPrincipal> {
        let token = authorization_header.and_then(parse_bearer_token)?;
        let presented_hex = sha256_hex(token.as_bytes());
        let presented_bytes = presented_hex.as_bytes();

        let mut matched: Option<&McpPrincipal> = None;
        for record in &self.records {
            let eq = record.token_sha256_hex.as_bytes().ct_eq(presented_bytes);
            if bool::from(eq) && record.enabled {
                matched = Some(&record.principal);
            }
        }

        matched.cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(raw_token: &str, token_id: &str, enabled: bool) -> McpTokenRecord {
        McpTokenRecord {
            token_sha256_hex: sha256_hex(raw_token.as_bytes()),
            enabled,
            principal: McpPrincipal {
                token_id: token_id.to_owned(),
                trust_zone: McpTrustZone::InternalService,
                org: "ergondev".to_owned(),
                workspace: "core".to_owned(),
                pod: Some("pod-a".to_owned()),
                agent: "orchestrator".to_owned(),
            },
        }
    }

    #[test]
    fn parse_bearer_is_case_insensitive_and_strict() {
        assert_eq!(parse_bearer_token("Bearer abc123"), Some("abc123"));
        assert_eq!(parse_bearer_token("bearer abc123"), Some("abc123"));
        assert_eq!(parse_bearer_token("  BEARER   tok_xyz  "), Some("tok_xyz"));
        assert_eq!(parse_bearer_token("Basic abc123"), None);
        assert_eq!(parse_bearer_token("Bearer "), None);
        assert_eq!(parse_bearer_token("Bearer two tokens"), None);
    }

    #[test]
    fn authenticate_rejects_disabled_and_invalid_tokens() {
        let store = TokenStore::new(vec![
            sample_record("secret-enabled", "tok-1", true),
            sample_record("secret-disabled", "tok-2", false),
        ]);
        assert!(store.is_ok());
        let Ok(store) = store else {
            return;
        };

        assert_eq!(
            store
                .authenticate(Some("Bearer secret-enabled"))
                .map(|p| p.token_id),
            Some("tok-1".to_owned())
        );
        assert!(store.authenticate(Some("Bearer secret-disabled")).is_none());
        assert!(store.authenticate(Some("Bearer wrong")).is_none());
        assert!(store.authenticate(None).is_none());
    }

    #[test]
    fn rejects_non_lowercase_hex_digest() {
        let mut rec = sample_record("tok", "tok-1", true);
        rec.token_sha256_hex = rec.token_sha256_hex.to_ascii_uppercase();
        assert!(TokenStore::new(vec![rec]).is_err());
    }
}
