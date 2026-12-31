//! Object-oriented multi-harness dotfile and AI agent configuration sync.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

pub mod adapter;
pub mod cli;
pub mod engine;
pub mod error;
pub mod facade;
pub mod frontend;
pub mod hooks;
pub mod init;
pub mod ir;
pub mod lint;
pub mod mcp;
pub mod secrets;
pub mod store;
pub mod sync;

pub use error::{Error, Result, exit_code};
pub use facade::{DotsClient, ResolveRequest, SyncOptions};
pub use mcp::{
    AclDecision, AclEngine, AuditSink, McpAclEffect, McpAclRule, McpAuditRecord, McpPrincipal,
    McpRateLimitConfig, McpServer, McpServerConfig, McpTokenRecord, McpTrustZone, TokenStore,
    serve_tcp,
};
pub use sync::{
    CasConflict, CasConflictReason, CasSyncStore, ENCRYPTED_SYNC_SCHEMA_VERSION,
    EncryptedSyncEnvelope, ExportOptions, ExportReport, ExportedFileEntry, HTTP_STATUS_CONFLICT,
    LocalCasSyncStore, RebaseMergeResult, RebaseSyncOutcome, SealParams, SyncHead, SyncKey,
    SyncKeyring, open_envelope, rebase_json_payload, rebase_lines_payload, seal_envelope,
    sync_with_rebase,
};

/// Compute the lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
