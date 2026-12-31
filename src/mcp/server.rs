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
use crate::lint::budget::{DEFAULT_CORE_MEMORY_CAP_BYTES, GEMINI_HARD_CEILING_BYTES};
use crate::mcp::acl::{AclEngine, McpAclRule, validate_pattern};
use crate::mcp::audit::{AuditSink, McpAuditRecord, StderrAuditSink};
use crate::mcp::auth::{McpPrincipal, McpTokenRecord, TokenStore};
use crate::mcp::tools::{
    ToolContext, ToolError, execute_parsed_tool, parse_tool_call, tool_definitions,
};
use crate::mcp::transport::{
    DEFAULT_PROTOCOL_VERSION, HttpRequest, HttpResponse, ParsedHost, is_json_content_type,
    is_supported_protocol_version, normalize_origin, parse_host_authority, read_http_request,
    validate_request_host,
};
use crate::secrets::SECRET_SCHEME;
use crate::store::{StoreOrchestrator, StoreStackConfig};
use crate::sync::LocalCasSyncStore;
use crate::{Error, Result};

/// Default maximum HTTP request body size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default per-principal rate limit window duration in seconds.
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Default maximum requests per principal per window.
pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: u32 = 120;

/// Default maximum concurrent active TCP connections handled by the server.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 128;

/// Default absolute per-request deadline in seconds (Slowloris protection).
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;

/// Default graceful shutdown drain timeout in seconds.
pub const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 15;

/// Default maximum failed authentication attempts per peer IP per window.
pub const DEFAULT_AUTH_FAILURE_MAX_REQUESTS: u32 = 20;

/// Default failed authentication rate-limit window in seconds.
pub const DEFAULT_AUTH_FAILURE_WINDOW_SECS: u64 = 60;

/// Maximum bucket count before expired entries are pruned from a [`RateLimiter`].
const RATE_LIMIT_PRUNE_THRESHOLD: usize = 1024;

/// Default `Retry-After` header value in seconds for 429/503 responses.
const DEFAULT_RETRY_AFTER_SECS: u64 = 1;

/// Per-principal or per-IP fixed-window rate limit configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRateLimitConfig {
    /// Maximum number of requests allowed per key per window.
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

const fn default_max_concurrent_connections() -> usize {
    DEFAULT_MAX_CONCURRENT_CONNECTIONS
}

const fn default_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECS
}

const fn default_drain_timeout_secs() -> u64 {
    DEFAULT_DRAIN_TIMEOUT_SECS
}

const fn default_max_memory_bytes() -> usize {
    DEFAULT_CORE_MEMORY_CAP_BYTES
}

fn default_auth_failure_rate_limit() -> McpRateLimitConfig {
    McpRateLimitConfig {
        max_requests: DEFAULT_AUTH_FAILURE_MAX_REQUESTS,
        window_secs: DEFAULT_AUTH_FAILURE_WINDOW_SECS,
    }
}

/// Top-level configuration file for `agent-dots mcp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// Strict normalized `Host` / `:authority` allowlist (e.g. `["127.0.0.1:8080"]`, `["[::1]:8080"]`, `["gateway.local"]`).
    pub allowed_hosts: Vec<String>,
    /// Optional strict normalized `Origin` header allowlist.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Maximum HTTP request body size in bytes.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum concurrent TCP connections allowed before returning `503 Service Unavailable`.
    #[serde(default = "default_max_concurrent_connections")]
    pub max_concurrent_connections: usize,
    /// Absolute deadline in seconds for reading a full HTTP request (headers + body).
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Maximum duration in seconds to wait for in-flight requests during graceful drain.
    #[serde(default = "default_drain_timeout_secs")]
    pub drain_timeout_secs: u64,
    /// Per-principal rate limiting settings.
    #[serde(default)]
    pub rate_limit: McpRateLimitConfig,
    /// Per-IP (and 10x global) rate limiting settings for failed `401` authentication attempts.
    #[serde(default = "default_auth_failure_rate_limit")]
    pub auth_failure_rate_limit: McpRateLimitConfig,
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
    /// Explicit allowlist of `secret://` reference patterns permitted to resolve during `dots_apply`.
    /// Empty by default (deny all secret resolution over MCP).
    #[serde(default)]
    pub allowed_secret_refs: Vec<String>,
    /// Server-enforced memory/rule byte cap (default 16,000 bytes).
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: usize,
    /// Allow topic files (`topics/*`) up to the 23,500-byte extended ceiling.
    #[serde(default)]
    pub allow_topic_extended_cap: bool,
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
        for host in &self.allowed_hosts {
            if parse_host_authority(host).is_none() {
                return Err(Error::Mcp(format!(
                    "invalid allowed_hosts entry '{host}' (expected host[:port] or [ipv6][:port] without whitespace)"
                )));
            }
        }
        for origin in &self.allowed_origins {
            if origin.trim().is_empty() || origin.trim() != origin {
                return Err(Error::Mcp(format!(
                    "invalid allowed_origins entry '{origin}'"
                )));
            }
        }
        if self.max_body_bytes == 0 {
            return Err(Error::Mcp(
                "max_body_bytes must be greater than zero".into(),
            ));
        }
        if self.max_concurrent_connections == 0 {
            return Err(Error::Mcp(
                "max_concurrent_connections must be greater than zero".into(),
            ));
        }
        if self.request_timeout_secs == 0 {
            return Err(Error::Mcp(
                "request_timeout_secs must be greater than zero".into(),
            ));
        }
        if self.drain_timeout_secs == 0 {
            return Err(Error::Mcp(
                "drain_timeout_secs must be greater than zero".into(),
            ));
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > GEMINI_HARD_CEILING_BYTES {
            return Err(Error::Mcp(format!(
                "max_memory_bytes must be between 1 and {GEMINI_HARD_CEILING_BYTES}"
            )));
        }
        if self.rate_limit.max_requests == 0 || self.rate_limit.window_secs == 0 {
            return Err(Error::Mcp(
                "rate_limit max_requests and window_secs must be greater than zero".into(),
            ));
        }
        if self.auth_failure_rate_limit.max_requests == 0
            || self.auth_failure_rate_limit.window_secs == 0
        {
            return Err(Error::Mcp(
                "auth_failure_rate_limit max_requests and window_secs must be greater than zero"
                    .into(),
            ));
        }
        for secret_pat in &self.allowed_secret_refs {
            validate_pattern(secret_pat)?;
            if !secret_pat.starts_with(SECRET_SCHEME) || secret_pat.len() <= SECRET_SCHEME.len() {
                return Err(Error::Mcp(format!(
                    "allowed_secret_refs entry '{secret_pat}' must start with '{SECRET_SCHEME}' followed by a key pattern"
                )));
            }
        }
        let _ = TokenStore::new(self.tokens.clone())?;
        let _ = AclEngine::new(self.acl_rules.clone())?;
        Ok(())
    }
}

/// Error returned by [`RateLimiter`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitError {
    /// Quota exceeded; caller should wait `retry_after_secs` before retrying.
    Exceeded { retry_after_secs: u64 },
    /// Internal rate-limiter mutex was poisoned; fail closed with HTTP `503`.
    Poisoned,
}

struct WindowState {
    started_at: Instant,
    count: u32,
}

/// Thread-safe fixed-window rate limiter that fails closed on mutex poisoning.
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

    /// Check and consume one request quota unit for `key`.
    ///
    /// Fails closed with [`RateLimitError::Poisoned`] if the internal mutex is poisoned.
    pub fn check(&self, key: &str) -> std::result::Result<(), RateLimitError> {
        let now = Instant::now();
        let Ok(mut buckets) = self.buckets.lock() else {
            return Err(RateLimitError::Poisoned);
        };
        self.prune_if_needed(&mut buckets, now);

        let entry = buckets.entry(key.to_owned()).or_insert(WindowState {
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
            let retry_after_secs = remaining.as_secs().max(DEFAULT_RETRY_AFTER_SECS);
            return Err(RateLimitError::Exceeded { retry_after_secs });
        }
        entry.count += 1;
        Ok(())
    }

    /// Check whether `key` is currently rate-limited without consuming quota.
    pub fn is_limited(&self, key: &str) -> std::result::Result<(), RateLimitError> {
        let now = Instant::now();
        let Ok(mut buckets) = self.buckets.lock() else {
            return Err(RateLimitError::Poisoned);
        };
        self.prune_if_needed(&mut buckets, now);

        if let Some(entry) = buckets.get(key) {
            let elapsed = now.saturating_duration_since(entry.started_at);
            if elapsed < self.window && entry.count >= self.max_requests {
                let remaining = self.window.saturating_sub(elapsed);
                let retry_after_secs = remaining.as_secs().max(DEFAULT_RETRY_AFTER_SECS);
                return Err(RateLimitError::Exceeded { retry_after_secs });
            }
        }
        Ok(())
    }

    /// Record an event (such as an authentication failure) for `key`.
    pub fn record(&self, key: &str) -> std::result::Result<(), RateLimitError> {
        let now = Instant::now();
        let Ok(mut buckets) = self.buckets.lock() else {
            return Err(RateLimitError::Poisoned);
        };
        self.prune_if_needed(&mut buckets, now);

        let entry = buckets.entry(key.to_owned()).or_insert(WindowState {
            started_at: now,
            count: 0,
        });
        let elapsed = now.saturating_duration_since(entry.started_at);
        if elapsed >= self.window {
            entry.started_at = now;
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        Ok(())
    }

    fn prune_if_needed(&self, buckets: &mut BTreeMap<String, WindowState>, now: Instant) {
        if buckets.len() > RATE_LIMIT_PRUNE_THRESHOLD {
            let window = self.window;
            buckets.retain(|_, state| now.saturating_duration_since(state.started_at) < window);
        }
    }
}

/// Runtime state shared across worker threads.
pub struct McpServer {
    allowed_hosts: Vec<ParsedHost>,
    allowed_origins: BTreeSet<String>,
    max_body_bytes: usize,
    max_concurrent_connections: usize,
    request_timeout_secs: u64,
    drain_timeout_secs: u64,
    tokens: TokenStore,
    acl: AclEngine,
    rate_limiter: RateLimiter,
    auth_failure_limiter: RateLimiter,
    global_auth_failure_limiter: RateLimiter,
    audit: Arc<dyn AuditSink>,
    tools: ToolContext,
    draining: AtomicBool,
    in_flight: AtomicUsize,
    active_connections: AtomicUsize,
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
        let allowed_hosts: Vec<ParsedHost> = config
            .allowed_hosts
            .iter()
            .filter_map(|h| parse_host_authority(h))
            .collect();
        let allowed_origins = config
            .allowed_origins
            .iter()
            .map(|o| normalize_origin(o))
            .collect();
        let tokens = TokenStore::new(config.tokens)?;
        let acl = AclEngine::new(config.acl_rules)?;
        let rate_limiter = RateLimiter::new(&config.rate_limit);
        let auth_failure_limiter = RateLimiter::new(&config.auth_failure_rate_limit);
        let global_auth_failure_limiter = RateLimiter::new(&McpRateLimitConfig {
            max_requests: config
                .auth_failure_rate_limit
                .max_requests
                .saturating_mul(10),
            window_secs: config.auth_failure_rate_limit.window_secs,
        });
        let orchestrator = StoreOrchestrator::from_config(config.stores)?;

        let mut private_url_patterns = config.private_url_patterns;
        private_url_patterns.extend(extra_private_url_patterns);

        let store_locks: BTreeMap<String, Mutex<()>> = orchestrator
            .stores()
            .iter()
            .map(|s| (s.id().to_owned(), Mutex::new(())))
            .collect();

        let state_dir = config.state_dir.unwrap_or(default_state_dir);
        let cas_sync_store = LocalCasSyncStore::new(state_dir.join("cas-sync"))?;

        let tools = ToolContext {
            config_dir: config.config_dir.unwrap_or(default_config_dir),
            overlay_dirs: if config.overlay_dirs.is_empty() {
                default_overlay_dirs
            } else {
                config.overlay_dirs
            },
            state_dir,
            target_dir: config.target_dir.unwrap_or(default_target_dir),
            private_url_patterns,
            allowed_secret_refs: config.allowed_secret_refs,
            max_memory_bytes: config.max_memory_bytes,
            allow_topic_extended_cap: config.allow_topic_extended_cap,
            mutation_lock: Mutex::new(()),
            store_locks,
            client: DotsClient::new(),
            orchestrator,
            cas_sync_store,
        };

        Ok(Arc::new(Self {
            allowed_hosts,
            allowed_origins,
            max_body_bytes: config.max_body_bytes,
            max_concurrent_connections: config.max_concurrent_connections,
            request_timeout_secs: config.request_timeout_secs,
            drain_timeout_secs: config.drain_timeout_secs,
            tokens,
            acl,
            rate_limiter,
            auth_failure_limiter,
            global_auth_failure_limiter,
            audit,
            tools,
            draining: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            active_connections: AtomicUsize::new(0),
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

    /// Return the count of currently open worker connections.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::SeqCst)
    }

    /// Wait up to `timeout` for all in-flight requests to complete.
    ///
    /// Returns `true` if `in_flight()` reached zero before `timeout`, or `false` on timeout.
    pub fn wait_for_drain(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.in_flight() > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// Return the configured max HTTP body size.
    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Handle a single accepted TCP connection end-to-end.
    pub fn handle_connection(&self, mut stream: TcpStream) {
        let started = Instant::now();
        let req_timeout = Duration::from_secs(self.request_timeout_secs);
        let _ = stream.set_read_timeout(Some(req_timeout));
        let _ = stream.set_write_timeout(Some(req_timeout));

        let peer_ip = stream.peer_addr().ok().map(|addr| addr.ip().to_string());

        let Ok(cloned) = stream.try_clone() else {
            return;
        };

        let response = match read_http_request(cloned, self.max_body_bytes, req_timeout) {
            Ok(req) => self.handle_request_with_peer(&req, peer_ip.as_deref()),
            Err(transport_err) => {
                let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let record = McpAuditRecord::new(
                    None,
                    "HTTP <transport>".to_owned(),
                    transport_err.decision,
                    transport_err.response.status,
                    duration_ms,
                );
                self.audit.record(&record);
                transport_err.response
            }
        };
        let _ = response.write_to(&mut stream);
    }

    /// Process a parsed [`HttpRequest`] and emit a structured audit record.
    #[must_use]
    pub fn handle_request(&self, req: &HttpRequest) -> HttpResponse {
        self.handle_request_with_peer(req, None)
    }

    /// Process a parsed [`HttpRequest`] associated with an optional peer IP and emit an audit record.
    #[must_use]
    pub fn handle_request_with_peer(
        &self,
        req: &HttpRequest,
        peer_ip: Option<&str>,
    ) -> HttpResponse {
        let started = Instant::now();
        let outcome = self.dispatch_inner(req, peer_ip);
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

    fn dispatch_inner(&self, req: &HttpRequest, peer_ip: Option<&str>) -> DispatchOutcome {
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

        // Method check: only POST /mcp is permitted (all other methods return 405 + Allow: POST + -32600).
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
                    "only POST /mcp is supported (stateless Streamable HTTP)",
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
        let outcome = self.dispatch_post(req, peer_ip);
        drop(guard);
        outcome
    }

    fn dispatch_post(&self, req: &HttpRequest, peer_ip: Option<&str>) -> DispatchOutcome {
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

        // 2. Strict Host / :authority allowlist validation.
        if !validate_request_host(req, &self.allowed_hosts) {
            return DispatchOutcome::simple(
                None,
                "POST /mcp".to_owned(),
                "host_denied",
                HttpResponse::jsonrpc_error(
                    403,
                    "Forbidden",
                    Value::Null,
                    -32003,
                    "Host or :authority is invalid, mismatched, or not in allowed_hosts",
                ),
            );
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

        // 4. Protocol version validation (when present): require 2025-06-18 strictly.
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
                    format!(
                        "unsupported MCP-Protocol-Version '{version}' (expected '{DEFAULT_PROTOCOL_VERSION}')"
                    ),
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
        // Authenticate FIRST so unauthenticated failed-auth bursts can never lock out valid tokens.
        let Some(principal) = self.tokens.authenticate(req.header("authorization")) else {
            let peer_key = peer_ip.unwrap_or("unknown");
            let limited = self
                .auth_failure_limiter
                .is_limited(peer_key)
                .and_then(|()| self.global_auth_failure_limiter.is_limited("global"));
            if let Err(err) = limited {
                return rate_limit_outcome(None, err, "auth_rate_limited");
            }
            if let Err(RateLimitError::Poisoned) = self
                .auth_failure_limiter
                .record(peer_key)
                .and_then(|()| self.global_auth_failure_limiter.record("global"))
            {
                return rate_limit_outcome(None, RateLimitError::Poisoned, "rate_limiter_poisoned");
            }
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

        // 8. Per-principal rate limiting (fail closed on mutex poison).
        if let Err(err) = self.rate_limiter.check(&principal.token_id) {
            return rate_limit_outcome(Some(principal), err, "rate_limited");
        }

        // 9. Parse JSON-RPC 2.0 request.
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

        let is_notification = !obj.contains_key("id");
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

        self.dispatch_jsonrpc(principal, id, is_notification, method, params)
    }

    fn dispatch_jsonrpc(
        &self,
        principal: McpPrincipal,
        id: Value,
        is_notification: bool,
        method: &str,
        params: Value,
    ) -> DispatchOutcome {
        match method {
            "initialize" => {
                // Per MCP Streamable HTTP spec, accept omitted params or any client protocolVersion
                // string and negotiate back the server's supported version (`2025-06-18`).
                let Some(params_obj) = params.as_object() else {
                    return DispatchOutcome::simple(
                        Some(principal),
                        method.to_owned(),
                        "invalid_params",
                        HttpResponse::jsonrpc_error(
                            400,
                            "Bad Request",
                            id,
                            -32602,
                            "initialize params must be an object",
                        ),
                    );
                };
                if let Some(pv) = params_obj.get("protocolVersion")
                    && !pv.is_string()
                {
                    return DispatchOutcome::simple(
                        Some(principal),
                        method.to_owned(),
                        "invalid_params",
                        HttpResponse::jsonrpc_error(
                            400,
                            "Bad Request",
                            id,
                            -32602,
                            "initialize params.protocolVersion must be a string",
                        ),
                    );
                }

                let result = json!({
                    "protocolVersion": DEFAULT_PROTOCOL_VERSION,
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
                if is_notification || id.is_null() {
                    DispatchOutcome::simple(
                        Some(principal),
                        method.to_owned(),
                        "allow",
                        accepted_empty_response(),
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
            _ if is_notification => DispatchOutcome::simple(
                Some(principal),
                method.to_owned(),
                "notification_accepted",
                accepted_empty_response(),
            ),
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
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ToolCallParams {
            name: String,
            #[serde(default = "default_empty_json_object")]
            arguments: Value,
            #[serde(default, rename = "_meta")]
            _meta: Option<Value>,
        }

        fn default_empty_json_object() -> Value {
            Value::Object(serde_json::Map::new())
        }

        let call_params: ToolCallParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(err) => {
                return DispatchOutcome::simple(
                    Some(principal),
                    "tools/call".to_owned(),
                    "invalid_params",
                    HttpResponse::jsonrpc_error(
                        400,
                        "Bad Request",
                        id,
                        -32602,
                        format!("invalid tools/call params: {err}"),
                    ),
                );
            }
        };

        let tool_name = call_params.name.trim().to_owned();
        if tool_name.is_empty() {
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
        }
        if !call_params.arguments.is_object() {
            return DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name),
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

        let parsed_call = match parse_tool_call(&tool_name, &call_params.arguments) {
            Ok(parsed) => parsed,
            Err(ToolError::UnknownTool(msg)) => {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name),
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
                    tool: Some(tool_name),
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
                    tool: Some(tool_name),
                    target: None,
                    decision: "forbidden",
                    matched_rule: None,
                    response: HttpResponse::jsonrpc_error(403, "Forbidden", id, -32003, msg),
                };
            }
            Err(ToolError::Unavailable(msg)) => {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name),
                    target: None,
                    decision: "service_unavailable",
                    matched_rule: None,
                    response: HttpResponse::jsonrpc_error(
                        503,
                        "Service Unavailable",
                        id,
                        -32603,
                        msg,
                    ),
                };
            }
            Err(ToolError::Conflict(conflict)) => {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32009,
                        "message": conflict.to_string(),
                        "data": conflict,
                    }
                });
                let payload = serde_json::to_vec(&body).unwrap_or_default();
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name),
                    target: None,
                    decision: "cas_conflict",
                    matched_rule: None,
                    response: HttpResponse::json(409, "Conflict", payload),
                };
            }
            Err(ToolError::Execution(msg)) => {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name),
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

        let target = parsed_call.target().to_owned();
        let (decision_reason, matched_rule) = if parsed_call.requires_per_item_acl() {
            // For wildcard collection operations (`dots_list_layers` without repo, `dots_sync_stores`
            // without store), verify the principal has at least tool-level visibility first, then
            // enforce per-item ACL inside the tool handler.
            if !self.acl.is_tool_visible(&principal, &tool_name) {
                let fallback = self.acl.authorize(&principal, &tool_name, &target);
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name),
                    target: Some(target),
                    decision: fallback.reason,
                    matched_rule: fallback.matched_rule,
                    response: HttpResponse::jsonrpc_error(
                        403,
                        "Forbidden",
                        id,
                        -32003,
                        format!("access denied ({})", fallback.reason),
                    ),
                };
            }
            let summary = self.acl.authorize(&principal, &tool_name, &target);
            (
                if summary.allowed {
                    summary.reason
                } else {
                    "per_item_acl"
                },
                summary.matched_rule,
            )
        } else {
            let acl_decision = self.acl.authorize(&principal, &tool_name, &target);
            if !acl_decision.allowed {
                return DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name),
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
            (acl_decision.reason, acl_decision.matched_rule)
        };

        match execute_parsed_tool(&self.tools, &self.acl, &principal, parsed_call) {
            Ok(result) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name),
                target: Some(target),
                decision: decision_reason,
                matched_rule,
                response: jsonrpc_ok(id, result),
            },
            Err(ToolError::Forbidden(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name),
                target: Some(target),
                decision: "policy_denied",
                matched_rule,
                response: HttpResponse::jsonrpc_error(403, "Forbidden", id, -32003, msg),
            },
            Err(ToolError::InvalidParams(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name),
                target: Some(target),
                decision: "invalid_params",
                matched_rule,
                response: HttpResponse::jsonrpc_error(400, "Bad Request", id, -32602, msg),
            },
            Err(ToolError::UnknownTool(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name),
                target: Some(target),
                decision: "unknown_tool",
                matched_rule,
                response: HttpResponse::jsonrpc_error(400, "Bad Request", id, -32601, msg),
            },
            Err(ToolError::Unavailable(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name),
                target: Some(target),
                decision: "service_unavailable",
                matched_rule,
                response: HttpResponse::jsonrpc_error(503, "Service Unavailable", id, -32603, msg),
            },
            Err(ToolError::Conflict(conflict)) => {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32009,
                        "message": conflict.to_string(),
                        "data": conflict,
                    }
                });
                let payload = serde_json::to_vec(&body).unwrap_or_default();
                DispatchOutcome {
                    principal: Some(principal),
                    method: "tools/call".to_owned(),
                    tool: Some(tool_name),
                    target: Some(target),
                    decision: "cas_conflict",
                    matched_rule,
                    response: HttpResponse::json(409, "Conflict", payload),
                }
            }
            Err(ToolError::Execution(msg)) => DispatchOutcome {
                principal: Some(principal),
                method: "tools/call".to_owned(),
                tool: Some(tool_name),
                target: Some(target),
                decision: "tool_error",
                matched_rule,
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

    fn try_acquire_owned_connection(self: &Arc<Self>) -> Option<OwnedConnectionGuard> {
        let mut current = self.active_connections.load(Ordering::SeqCst);
        loop {
            if current >= self.max_concurrent_connections {
                return None;
            }
            match self.active_connections.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(OwnedConnectionGuard(Arc::clone(self))),
                Err(observed) => current = observed,
            }
        }
    }

    /// Bind and serve `POST /mcp` on `listener` until `server.begin_drain()` is called, then
    /// wait up to `drain_timeout_secs` for in-flight requests to finish.
    pub fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let _ = listener.set_nonblocking(true);
        loop {
            if self.is_draining() {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _addr)) => {
                    let _ = stream.set_nonblocking(false);

                    // H4: Enforce concurrent connection cap atomically.
                    let Some(conn_guard) = self.try_acquire_owned_connection() else {
                        let resp = HttpResponse::jsonrpc_error(
                            503,
                            "Service Unavailable",
                            Value::Null,
                            -32603,
                            "server connection limit exceeded",
                        )
                        .with_header("Retry-After", DEFAULT_RETRY_AFTER_SECS.to_string());
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let _ = resp.write_to(&mut stream);
                        let record = McpAuditRecord::new(
                            None,
                            "TCP accept".to_owned(),
                            "connection_limit_exceeded",
                            503,
                            0,
                        );
                        self.audit.record(&record);
                        continue;
                    };

                    let server = Arc::clone(&self);
                    let spawn_res =
                        thread::Builder::new()
                            .name("mcp-worker".to_owned())
                            .spawn(move || {
                                let _conn_guard = conn_guard;
                                server.handle_connection(stream);
                            });
                    if let Err(_err) = spawn_res {
                        let record = McpAuditRecord::new(
                            None,
                            "TCP accept".to_owned(),
                            "worker_spawn_failed",
                            503,
                            0,
                        );
                        self.audit.record(&record);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) if is_transient_accept_error(&err) => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    return Err(Error::Mcp(format!("accept failed: {err}")));
                }
            }
        }
        let _ = self.wait_for_drain(Duration::from_secs(self.drain_timeout_secs));
        Ok(())
    }
}

/// Bind a [`TcpListener`] on `bind_addr` and serve until drained.
///
/// Emits a warning to stderr when binding to a non-loopback address over plain HTTP.
pub fn serve_tcp(bind_addr: SocketAddr, server: Arc<McpServer>) -> Result<()> {
    if !bind_addr.ip().is_loopback() {
        eprintln!(
            "WARNING: binding MCP server to non-loopback address {bind_addr} over plain HTTP; \
             place behind a TLS-terminating reverse proxy or bind to a loopback interface"
        );
    }
    let listener = TcpListener::bind(bind_addr)
        .map_err(|err| Error::Mcp(format!("failed to bind {bind_addr}: {err}")))?;
    server.serve_listener(listener)
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::TimedOut
    ) {
        return true;
    }
    // Unix transient accept errors: EAGAIN(11), ENOMEM(12), ENFILE(23), EMFILE(24), ENOBUFS(105).
    matches!(err.raw_os_error(), Some(11 | 12 | 23 | 24 | 105))
}

fn rate_limit_outcome(
    principal: Option<McpPrincipal>,
    err: RateLimitError,
    exceeded_decision: &'static str,
) -> DispatchOutcome {
    match err {
        RateLimitError::Exceeded { retry_after_secs } => DispatchOutcome::simple(
            principal,
            "POST /mcp".to_owned(),
            exceeded_decision,
            HttpResponse::jsonrpc_error(
                429,
                "Too Many Requests",
                Value::Null,
                -32029,
                "rate limit exceeded",
            )
            .with_header("Retry-After", retry_after_secs.to_string()),
        ),
        RateLimitError::Poisoned => DispatchOutcome::simple(
            principal,
            "POST /mcp".to_owned(),
            "rate_limiter_unavailable",
            HttpResponse::jsonrpc_error(
                503,
                "Service Unavailable",
                Value::Null,
                -32603,
                "rate limiter unavailable",
            )
            .with_header("Retry-After", DEFAULT_RETRY_AFTER_SECS.to_string()),
        ),
    }
}

fn accepted_empty_response() -> HttpResponse {
    HttpResponse {
        status: 202,
        reason: "Accepted",
        headers: Vec::new(),
        body: Vec::new(),
    }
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

struct OwnedConnectionGuard(Arc<McpServer>);

impl Drop for OwnedConnectionGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::SeqCst);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_fails_closed_when_poisoned() {
        let limiter = Arc::new(RateLimiter::new(&McpRateLimitConfig {
            max_requests: 10,
            window_secs: 60,
        }));
        let limiter_clone = Arc::clone(&limiter);
        let handle = thread::spawn(move || {
            let _guard = limiter_clone.buckets.lock();
            panic!("intentional poison for L6 test");
        });
        assert!(handle.join().is_err());

        assert_eq!(limiter.check("tok-1"), Err(RateLimitError::Poisoned));
        assert_eq!(limiter.is_limited("tok-1"), Err(RateLimitError::Poisoned));
        assert_eq!(limiter.record("tok-1"), Err(RateLimitError::Poisoned));
    }
}
