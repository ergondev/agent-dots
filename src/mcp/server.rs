//! Stateless Streamable HTTP MCP server, rate limiter, and JSON-RPC 2.0 dispatcher.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::facade::DotsClient;
use crate::mcp::acl::{AclEngine, McpAclRule};
use crate::mcp::audit::{AuditSink, McpAuditRecord, StderrAuditSink};
use crate::mcp::auth::{McpPrincipal, McpTokenRecord, TokenStore};
use crate::mcp::tools::{ToolContext, ToolError, call_tool, resolve_tool_target, tool_definitions};
use crate::mcp::transport::{
    HttpRequest, HttpResponse, is_json_content_type, is_supported_protocol_version, normalize_host,
    normalize_origin, read_http_request,
};
use crate::store::{StoreOrchestrator, StoreStackConfig};
use crate::{Error, Result};

/// Default maximum HTTP request body size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default per-principal rate limit window duration in seconds.
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Default maximum requests per principal per window.
pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 120;

/// Default socket read/write timeout in seconds.
const SOCKET_TIMEOUT_SECS: u64 = 15;

/// Default `Retry-After` header value in seconds for 429/503 responses.
const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

/// Per-principal fixed-window rate limit configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRateLimitConfig {
    /// Maximum number of authenticated requests allowed per principal per window.
    #[serde(default = "default_rate_limit_max_requests")]
    pub max_requests: u32,
    /// Window length in seconds.
    #[serde(default = "default_rate_limit_window_secs")]
    pub window_secs: u64,
}

impl Default for McpRateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: DEFAULT_RATE_LIMIT_MAX_REQUESTS,
            window_secs: DEFAULT_RATE_LIMIT_WINDOW_SECS,
        }
    }
}

const fn default_rate_limit_max_requests() -> u32 {
    DEFAULT_RATE_LIMIT_MAX_REQUESTS
}

const fn default_rate_limit_window_secs() -> u64 {
    DEFAULT_RATE_LIMIT_WINDOW_SECS
}

const fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

/// Top-level configuration file for `agent-dots mcp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// Strict normalized `Host` header allowlist (e.g. `["127.0.0.1:8080"]`).
    pub allowed_hosts: Vec<String>,
    /// Optional strict normalized `Origin` header allowlist.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Maximum HTTP request body size in bytes.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Per-principal rate limiting settings.
    #[serde(default)]
    pub rate_limit: McpRateLimitConfig,
    /// Server-side bearer token records (SHA-256 digests only).
    #[serde(default)]
    pub tokens: Vec<McpTokenRecord>,
    /// 7-layer default-deny ACL rules.
    #[serde(default)]
    pub acl_rules: Vec<McpAclRule>,
    /// Optional store stack configuration (falls back to `config_dir` if omitted).
    #[serde(default)]
    pub stores: StoreStackConfig,
    /// Optional base config directory override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_dir: Option<PathBuf>,
    /// Optional overlay directories override.
    #[serde(default)]
    pub overlay_dirs: Vec<PathBuf>,
    /// Optional state directory override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    /// Optional target directory override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<PathBuf>,
    /// Additional disallowed private URL patterns.
    #[serde(default)]
    pub private_url_patterns: Vec<String>,
}

impl McpServerConfig {
    /// Load and parse an [`McpServerConfig`] from a `.toml`, `.yaml`, `.yml`, or `.json` file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let config: Self = match ext.as_str() {
            "toml" => toml::from_str(&content)
                .map_err(|err| Error::Mcp(format!("invalid MCP config TOML: {err}")))?,
            "yaml" | "yml" => serde_yaml_ng::from_str(&content)
                .map_err(|err| Error::Mcp(format!("invalid MCP config YAML: {err}")))?,
            "json" => serde_json::from_str(&content)
                .map_err(|err| Error::Mcp(format!("invalid MCP config JSON: {err}")))?,
            other => {
                return Err(Error::Mcp(format!(
                    "unsupported MCP config extension '.{other}' for {}",
                    path.display()
                )));
            }
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate server configuration invariants.
    pub fn validate(&self) -> Result<()> {
        if self.allowed_hosts.is_empty() {
            return Err(Error::Mcp("allowed_hosts must not be empty".into()));
        }
        if self.max_body_bytes == 0 {
            return Err(Error::Mcp(
                "max_body_bytes must be greater than zero".into(),
            ));
        }
        if self.rate_limit.max_requests == 0 || self.rate_limit.window_secs == 0 {
            return Err(Error::Mcp(
                "rate_limit max_requests and window_secs must be greater than zero".into(),
            ));
        }
        let _ = TokenStore::new(self.tokens.clone())?;
        let _ = AclEngine::new(self.acl_rules.clone())?;
        Ok(())
    }
}

struct WindowState {
    started_at: Instant,
    count: u32,
}

/// Thread-safe per-principal fixed-window rate limiter.
pub struct RateLimiter {
    max_requests: u32,
    window: Duration,
    buckets: Mutex<BTreeMap<String, WindowState>>,
}

impl RateLimiter {
    /// Construct a [`RateLimiter`] from [`McpRateLimitConfig`].
    #[must_use]
    pub fn new(config: &McpRateLimitConfig) -> Self {
        Self {
            max_requests: config.max_requests,
            window: Duration::from_secs(config.window_secs.max(1)),
            buckets: Mutex::new(BTreeMap::new()),
        }
    }

    /// Check and consume one request quota unit for `token_id`.
    ///
    /// Returns `Ok(())` when allowed or `Err(retry_after_secs)` when rate limited.
    pub fn check(&self, token_id: &str) -> std::result::Result<(), u64> {
        let now = Instant::now();
        let Ok(mut buckets) = self.buckets.lock() else {
            return Ok(());
        };
        let entry = buckets.entry(token_id.to_owned()).or_insert(WindowState {
            started_at: now,
            count: 0,
        });
        let elapsed = now.saturating_duration_since(entry.started_at);
        if elapsed >= self.window {
            entry.started_at = now;
            entry.count = 0;
        }
        if entry.count >= self.max_requests {
            let remaining = self.window.saturating_sub(elapsed);
            let secs = remaining.as_secs().max(DEFAULT_RETRY_AFTER_SECS);
            return Err(secs);
        }
        entry.count += 1;
        Ok(())
    }
}

/// Runtime state shared across worker threads.
pub struct McpServer {
    allowed_hosts: BTreeSet<String>,
    allowed_origins: BTreeSet<String>,
    max_body_bytes: usize,
    tokens: TokenStore,
    acl: AclEngine,
    rate_limiter: RateLimiter,
    audit: Arc<dyn AuditSink>,
    tools: ToolContext,
    draining: AtomicBool,
    in_flight: AtomicUsize,
}

impl McpServer {
    /// Build an [`McpServer`] from validated config, runtime directories, and audit sink.
    pub fn new(
        config: McpServerConfig,
        default_config_dir: PathBuf,
        default_overlay_dirs: Vec<PathBuf>,
        default_state_dir: PathBuf,
        default_target_dir: PathBuf,
        extra_private_url_patterns: Vec<String>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Arc<Self>> {
        config.validate()?;
        let allowed_hosts = config
            .allowed_hosts
            .iter()
            .map(|h| normalize_host(h))
            .collect();
        let allowed_origins = config
            .allowed_origins
            .iter()
            .map(|o| normalize_origin(o))
            .collect();
        let tokens = TokenStore::new(config.tokens)?;
        let acl = AclEngine::new(config.acl_rules)?;
        let rate_limiter = RateLimiter::new(&config.rate_limit);
        let orchestrator = StoreOrchestrator::from_config(config.stores)?;

        let mut private_url_patterns = config.private_url_patterns;
        private_url_patterns.extend(extra_private_url_patterns);

        let tools = ToolContext {
            config_dir: config.config_dir.unwrap_or(default_config_dir),
            overlay_dirs: if config.overlay_dirs.is_empty() {
                default_overlay_dirs
            } else {
                config.overlay_dirs
            },
            state_dir: config.state_dir.unwrap_or(default_state_dir),
            target_dir: config.target_dir.unwrap_or(default_target_dir),
            private_url_patterns,
            client: DotsClient::new(),
            orchestrator,
        };

        Ok(Arc::new(Self {
            allowed_hosts,
            allowed_origins,
            max_body_bytes: config.max_body_bytes,
            tokens,
            acl,
            rate_limiter,
            audit,
            tools,
            draining: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
        }))
    }

    /// Build an [`McpServer`] with default stderr JSON audit logging.
    pub fn with_stderr_audit(
        config: McpServerConfig,
        default_config_dir: PathBuf,
        default_overlay_dirs: Vec<PathBuf>,
        default_state_dir: PathBuf,
        default_target_dir: PathBuf,
        extra_private_url_patterns: Vec<String>,
    ) -> Result<Arc<Self>> {
        Self::new(
            config,
            default_config_dir,
            default_overlay_dirs,
            default_state_dir,
            default_target_dir,
            extra_private_url_patterns,
            Arc::new(StderrAuditSink),
        )
    }

    /// Mark the server as draining so new requests receive HTTP `503` + `Retry-After`.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    /// Return `true` when the server is draining for graceful shutdown.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Return the count of currently executing requests.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Return the configured max HTTP body size.
    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Handle a single accepted TCP connection end-to-end.
    pub fn handle_connection(&self, mut stream: TcpStream) {
        let timeout = Some(Duration::from_secs(SOCKET_TIMEOUT_SECS));
        let _ = stream.set_read_timeout(timeout);
        let _ = stream.set_write_timeout(timeout);

        let Ok(cloned) = stream.try_clone() else {
            return;
        };

        let response = match read_http_request(cloned, self.max_body_bytes) {
            Ok(req) => self.handle_request(&req),
            Err(resp) => resp,
        };
        let _ = response.write_to(&mut stream);
    }

    /// Process a parsed [`HttpRequest`] and emit a structured audit record.
    #[must_use]
    pub fn handle_request(&self, req: &HttpRequest) -> HttpResponse {
        let started = Instant::now();
        let outcome = self.dispatch_inner(req);
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let record = McpAuditRecord::new(
            outcome.principal.as_ref(),
            outcome.method,
            outcome.decision,
            outcome.response.status,
            duration_ms,
        )
        .with_tool(outcome.tool)
        .with_target(outcome.target)
        .with_matched_rule(outcome.matched_rule);
        self.audit.record(&record);

        outcome.response
    }

    fn dispatch_inner(&self, req: &HttpRequest) -> DispatchOutcome {
        let http_method = format!("HTTP {}", req.method);

        // Route check.
        if req.path != "/mcp" {
            return DispatchOutcome::simple(
                None,
                http_method,
                "not_found",
                HttpResponse::jsonrpc_error(
                    404,
                    "Not Found",
                    Value::Null,
                    -32600,
                    "endpoint not found",
                ),
            );
        }

        // Method check: only POST /mcp is permitted.
        if req.method.eq_ignore_ascii_case("GET") || req.method.eq_ignore_ascii_case("DELETE") {
            return DispatchOutcome::simple(
                None,
                http_method,
                "method_not_allowed",
                HttpResponse::jsonrpc_error(
                    405,
                    "Method Not Allowed",
                    Value::Null,
                    -32600,
                    "only POST /mcp is supported (stateless Streamable HTTP)",
                )
                .with_header("Allow", "POST"),
            );
        }
        if !req.method.eq_ignore_ascii_case("POST") {
            return DispatchOutcome::simple(
                None,
                http_method,
                "method_not_allowed",
                HttpResponse::jsonrpc_error(
                    405,
                    "Method Not Allowed",
                    Value::Null,
                    -32600,
                    "method not allowed",
                )
                .with_header("Allow", "POST"),
            );
        }

        // Graceful shutdown / draining guard.
        if self.is_draining() {
            return DispatchOutcome::simple(
                None,
                http_method,
                "draining",
                HttpResponse::jsonrpc_error(
                    503,
                    "Service Unavailable",
                    Value::Null,
                    -32603,
                    "server is draining",
                )
                .with_header("Retry-After", DEFAULT_RETRY_AFTER_SECS.to_string()),
            );
        }

        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let guard = InFlightGuard(&self.in_flight);
        let outcome = self.dispatch_post(req);
        drop(guard);
        outcome
    }

    fn dispatch_post(&self, req: &HttpRequest) -> DispatchOutcome {
        // 1. Strict statelessness: reject Mcp-Session-Id.
        if req.header("mcp-session-id").is_some() {
            return DispatchOutcome::simple(
                None,
                "POST /mcp".to_owned(),
                "session_id_rejected",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    Value::Null,
                    -32600,
                    "Mcp-Session-Id is forbidden: this server is strictly stateless",
                ),
            );
        }

        // 2. Host allowlist validation.
        match req.header("host") {
            Some(host) if self.allowed_hosts.contains(&normalize_host(host)) => {}
            _ => {
                return DispatchOutcome::simple(
                    None,
                    "POST /mcp".to_owned(),
                    "host_denied",
                    HttpResponse::jsonrpc_error(
                        403,
                        "Forbidden",
                        Value::Null,
                        -32003,
                        "Host header is not in allowed_hosts",
                    ),
                );
            }
        }

        // 3. Origin allowlist validation (when present).
        if let Some(origin) = req.header("origin")
            && !self.allowed_origins.contains(&normalize_origin(origin))
        {
            return DispatchOutcome::simple(
                None,
                "POST /mcp".to_owned(),
                "origin_denied",
                HttpResponse::jsonrpc_error(
                    403,
                    "Forbidden",
                    Value::Null,
                    -32003,
                    "Origin header is not in allowed_origins",
                ),
            );
        }

        // 4. Protocol version validation (when present).
        if let Some(version) = req.header("mcp-protocol-version")
            && !is_supported_protocol_version(version)
        {
            return DispatchOutcome::simple(
                None,
                "POST /mcp".to_owned(),
                "invalid_protocol_version",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    Value::Null,
                    -32600,
                    format!("unsupported MCP-Protocol-Version '{version}'"),
                ),
            );
        }

        // 5. Content-Type validation.
        match req.header("content-type") {
            Some(ct) if is_json_content_type(ct) => {}
            _ => {
                return DispatchOutcome::simple(
                    None,
                    "POST /mcp".to_owned(),
                    "unsupported_media_type",
                    HttpResponse::jsonrpc_error(
                        415,
                        "Unsupported Media Type",
                        Value::Null,
                        -32600,
                        "Content-Type must be application/json",
                    ),
                );
            }
        }

        // 6. Bearer authentication (never trust caller identity headers).
        let Some(principal) = self.tokens.authenticate(req.header("authorization")) else {
            return DispatchOutcome::simple(
                None,
                "POST /mcp".to_owned(),
                "unauthenticated",
                HttpResponse::jsonrpc_error(
                    401,
                    "Unauthorized",
                    Value::Null,
                    -32001,
                    "missing, invalid, or disabled bearer token",
                )
                .with_header("WWW-Authenticate", "Bearer"),
            );
        };

        // 7. Per-principal rate limiting.
        if let Err(retry_after) = self.rate_limiter.check(&principal.token_id) {
            return DispatchOutcome::simple(
                Some(principal),
                "POST /mcp".to_owned(),
                "rate_limited",
                HttpResponse::jsonrpc_error(
                    429,
                    "Too Many Requests",
                    Value::Null,
                    -32029,
                    "per-principal rate limit exceeded",
                )
                .with_header("Retry-After", retry_after.to_string()),
            );
        }

        // 8. Parse JSON-RPC 2.0 request.
        let parsed: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(err) => {
                return DispatchOutcome::simple(
                    Some(principal),
                    "POST /mcp".to_owned(),
                    "parse_error",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        Value::Null,
                        -32700,
                        format!("invalid JSON body: {err}"),
                    ),
                );
            }
        };

        let Some(obj) = parsed.as_object() else {
            return DispatchOutcome::simple(
                Some(principal),
                "POST /mcp".to_owned(),
                "invalid_request",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    Value::Null,
                    -32600,
                    "JSON-RPC request must be a JSON object",
                ),
            );
        };

        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        let is_v2 = obj
            .get("jsonrpc")
            .and_then(Value::as_str)
            .is_some_and(|v| v == "2.0");
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return DispatchOutcome::simple(
                Some(principal),
                "POST /mcp".to_owned(),
                "invalid_request",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    id,
                    -32600,
                    "missing or invalid JSON-RPC method",
                ),
            );
        };
        if !is_v2 {
            return DispatchOutcome::simple(
                Some(principal),
                method.to_owned(),
                "invalid_request",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    id,
                    -32600,
                    "jsonrpc version must be \"2.0\"",
                ),
            );
        }

        let params = obj
            .get("params")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

        self.dispatch_jsonrpc(principal, id, method, params)
    }

    fn dispatch_jsonrpc(
        &self,
        principal: McpPrincipal,
        id: Value,
        method: &str,
        params: Value,
    ) -> DispatchOutcome {
        match method {
            "initialize" => {
                let result = json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "agent-dots",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                });
                DispatchOutcome::simple(
                    Some(principal),
                    method.to_owned(),
                    "allow",
                    jsonrpc_ok(id, result),
                )
            }
            "notifications/initialized" => {
                if id.is_null() {
                    DispatchOutcome::simple(
                        Some(principal),
                        method.to_owned(),
                        "allow",
                        HttpResponse {
                            status: 202,
                            reason: "Accepted",
                            headers: Vec::new(),
                            body: Vec::new(),
                        },
                    )
                } else {
                    DispatchOutcome::simple(
                        Some(principal),
                        method.to_owned(),
                        "allow",
                        jsonrpc_ok(id, json!({})),
                    )
                }
            }
            "ping" => DispatchOutcome::simple(
                Some(principal),
                method.to_owned(),
                "allow",
                jsonrpc_ok(id, json!({})),
            ),
            "tools/list" => {
                let tools: Vec<_> = tool_definitions()
                    .into_iter()
                    .filter(|def| self.acl.is_tool_visible(&principal, def.name))
                    .collect();
                DispatchOutcome::simple(
                    Some(principal),
                    method.to_owned(),
                    "allow",
                    jsonrpc_ok(id, json!({ "tools": tools })),
                )
            }
            "tools/call" => self.handle_tools_call(principal, id, params),
            _ => DispatchOutcome::simple(
                Some(principal),
                method.to_owned(),
                "method_not_found",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    id,
                    -32601,
                    format!("unknown method '{method}'"),
                ),
            ),
        }
    }

    fn handle_tools_call(
        &self,
        principal: McpPrincipal,
        id: Value,
        params: Value,
    ) -> DispatchOutcome {
        let Some(obj) = params.as_object() else {
            return DispatchOutcome::simple(
                Some(principal),
                "tools/call".to_owned(),
                "invalid_params",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    id,
                    -32602,
                    "tools/call params must be an object",
                ),
            );
        };
        let Some(tool_name) = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::simple(
                Some(principal),
                "tools/call".to_owned(),
                "invalid_params",
                HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    id,
                    -32602,
                    "tools/call requires non-empty string 'name'",
                ),
            );
        };
        let arguments = obj
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        if !arguments.is_object() {
            return DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name.to_owned()),
                target: None,
                decision: "invalid_params",
                matched_rule: None,
                response: HttpResponse::jsonrpc_error(
                    400,
                    "Bad Request",
                    id,
                    -32602,
                    "tools/call 'arguments' must be an object",
                ),
            };
        }

        let target = match resolve_tool_target(tool_name, &arguments) {
            Ok(t) => t,
            Err(ToolError::UnknownTool(msg)) => {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name.to_owned()),
                    target: None,
                    decision: "unknown_tool",
                    matched_rule: None,
                    response: HttpResponse::jsonrpc_error(400, "Bad Request", id, -32601, msg),
                };
            }
            Err(ToolError::InvalidParams(msg)) => {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name.to_owned()),
                    target: None,
                    decision: "invalid_params",
                    matched_rule: None,
                    response: HttpResponse::jsonrpc_error(400, "Bad Request", id, -32602, msg),
                };
            }
            Err(ToolError::Forbidden(msg)) => {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name.to_owned()),
                    target: None,
                    decision: "forbidden",
                    matched_rule: None,
                    response: HttpResponse::jsonrpc_error(403, "Forbidden", id, -32003, msg),
                };
            }
            Err(ToolError::Execution(msg)) => {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name.to_owned()),
                    target: None,
                    decision: "error",
                    matched_rule: None,
                    response: jsonrpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": msg }],
                            "isError": true
                        }),
                    ),
                };
            }
        };

        let acl_decision = self.acl.authorize(&principal, tool_name, &target);
        if !acl_decision.allowed {
            return DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name.to_owned()),
                target: Some(target),
                decision: acl_decision.reason,
                matched_rule: acl_decision.matched_rule,
                response: HttpResponse::jsonrpc_error(
                    403,
                    "Forbidden",
                    id,
                    -32003,
                    format!("access denied ({})", acl_decision.reason),
                ),
            };
        }

        match call_tool(&self.tools, &principal, tool_name, &arguments) {
            Ok(result) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name.to_owned()),
                target: Some(target),
                decision: acl_decision.reason,
                matched_rule: acl_decision.matched_rule,
                response: jsonrpc_ok(id, result),
            },
            Err(ToolError::Forbidden(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name.to_owned()),
                target: Some(target),
                decision: "trust_zone_denied",
                matched_rule: acl_decision.matched_rule,
                response: HttpResponse::jsonrpc_error(403, "Forbidden", id, -32003, msg),
            },
            Err(ToolError::InvalidParams(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name.to_owned()),
                target: Some(target),
                decision: "invalid_params",
                matched_rule: acl_decision.matched_rule,
                response: HttpResponse::jsonrpc_error(400, "Bad Request", id, -32602, msg),
            },
            Err(ToolError::UnknownTool(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name.to_owned()),
                target: Some(target),
                decision: "unknown_tool",
                matched_rule: acl_decision.matched_rule,
                response: HttpResponse::jsonrpc_error(400, "Bad Request", id, -32601, msg),
            },
            Err(ToolError::Execution(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name.to_owned()),
                target: Some(target),
                decision: "tool_error",
                matched_rule: acl_decision.matched_rule,
                response: jsonrpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                ),
            },
        }
    }

    /// Bind and serve `POST /mcp` on `listener` until `server.begin_drain()` is called.
    pub fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let _ = listener.set_nonblocking(true);
        loop {
            if self.is_draining() {
                break;
            }
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let _ = stream.set_nonblocking(false);
                    let server = Arc::clone(&self);
                    thread::spawn(move || {
                        server.handle_connection(stream);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    return Err(Error::Mcp(format!("accept failed: {err}")));
                }
            }
        }
        Ok(())
    }
}

/// Bind a [`TcpListener`] on `bind_addr` and serve until drained.
pub fn serve_tcp(bind_addr: SocketAddr, server: Arc<McpServer>) -> Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|err| Error::Mcp(format!("failed to bind {bind_addr}: {err}")))?;
    server.serve_listener(listener)
}

fn jsonrpc_ok(id: Value, result: Value) -> HttpResponse {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    });
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    HttpResponse::json(200, "OK", body)
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct DispatchOutcome {
    principal: Option<McpPrincipal>,
    method: String,
    tool: Option<String>,
    target: Option<String>,
    decision: &'static str,
    matched_rule: Option<String>,
    response: HttpResponse,
}

impl DispatchOutcome {
    fn simple(
        principal: Option<McpPrincipal>,
        method: String,
        decision: &'static str,
        response: HttpResponse,
    ) -> Self {
        Self {
            principal,
            method,
            tool: None,
            target: None,
            decision,
            matched_rule: None,
            response,
        }
    }
}
