//! Stateless Streamable HTTP MCP server with 7-layer default-deny ACLs.

pub mod acl;
pub mod audit;
pub mod auth;
pub mod server;
pub mod tools;
pub mod transport;

pub use acl::{AclDecision, AclEngine, McpAclEffect, McpAclRule, pattern_matches};
pub use audit::{AuditSink, FileAuditSink, McpAuditRecord, MemoryAuditSink, StderrAuditSink};
pub use auth::{
    McpPrincipal, McpTokenRecord, McpTrustZone, TokenStore, is_valid_sha256_hex, parse_bearer_token,
};
pub use server::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_RATE_LIMIT_MAX_REQUESTS, DEFAULT_RATE_LIMIT_WINDOW_SECS,
    McpRateLimitConfig, McpServer, McpServerConfig, RateLimiter, serve_tcp,
};
pub use tools::{ToolContext, ToolDefinition, ToolError, tool_definitions};
pub use transport::{HttpRequest, HttpResponse, SUPPORTED_PROTOCOL_VERSIONS};
