//! Stateless Streamable HTTP MCP server with 7-layer default-deny ACLs.

pub mod acl;
pub mod audit;
pub mod auth;
pub mod server;
pub mod tools;
pub mod transport;

pub use acl::{
    AclDecision, AclEngine, KNOWN_TARGET_PREFIXES, KNOWN_TOOLS, KNOWN_TRUST_ZONES, McpAclEffect,
    McpAclRule, pattern_matches, validate_pattern,
};
pub use audit::{
    AuditSink, FileAuditSink, MAX_AUDIT_FIELD_LEN, McpAuditRecord, MemoryAuditSink,
    StderrAuditSink, sanitize_audit_field,
};
pub use auth::{
    McpPrincipal, McpTokenRecord, McpTrustZone, TokenStore, is_valid_sha256_hex, parse_bearer_token,
};
pub use server::{
    DEFAULT_AUTH_FAILURE_MAX_REQUESTS, DEFAULT_AUTH_FAILURE_WINDOW_SECS,
    DEFAULT_DRAIN_TIMEOUT_SECS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    DEFAULT_RATE_LIMIT_MAX_REQUESTS, DEFAULT_RATE_LIMIT_WINDOW_SECS, DEFAULT_REQUEST_TIMEOUT_SECS,
    McpRateLimitConfig, McpServer, McpServerConfig, RateLimitError, RateLimiter, serve_tcp,
};
pub use tools::{ToolContext, ToolDefinition, ToolError, parse_tool_call, tool_definitions};
pub use transport::{
    DEFAULT_PROTOCOL_VERSION, HttpRequest, HttpResponse, ParsedHost, SUPPORTED_PROTOCOL_VERSIONS,
    TransportError, parse_host_authority, validate_request_host,
};
