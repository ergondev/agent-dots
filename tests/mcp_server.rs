//! Integration tests for the stateless Streamable HTTP MCP server and 7-layer ACLs.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;

use agent_dots::frontend::TrustZone;
use agent_dots::mcp::{
    McpAclEffect, McpAclRule, McpRateLimitConfig, McpServer, McpServerConfig, McpTokenRecord,
    McpTrustZone, MemoryAuditSink,
};
use agent_dots::sha256_hex;
use agent_dots::store::{StoreEntryConfig, StoreStackConfig};
use serde_json::{Value, json};
use tempfile::TempDir;

const ADMIN_TOKEN: &str = "tok-admin-secret-value-12345";
const WORKER_TOKEN: &str = "tok-worker-secret-value-67890";
const EXTERNAL_TOKEN: &str = "tok-external-secret-value-abcde";
const DISABLED_TOKEN: &str = "tok-disabled-secret-value-fffff";

struct TestHarness {
    _tmp: TempDir,
    addr: std::net::SocketAddr,
    host_header: String,
    audit: MemoryAuditSink,
    server: Arc<McpServer>,
    layer_dir: std::path::PathBuf,
    repo_dir: std::path::PathBuf,
    _handle: thread::JoinHandle<()>,
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.server.begin_drain();
    }
}

struct RawHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

impl RawHttpResponse {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

fn spawn_harness(
    rate_limit: McpRateLimitConfig,
    max_body_bytes: usize,
) -> std::result::Result<TestHarness, Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let config_dir = tmp.path().join("config");
    let state_dir = tmp.path().join("state");
    let target_dir = tmp.path().join("target");
    let layer_dir = tmp.path().join("layer-host");
    let repo_dir = tmp.path().join("layer-repo");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&target_dir)?;
    fs::create_dir_all(&layer_dir)?;
    fs::create_dir_all(&repo_dir)?;

    // Seed a valid base node manifest for explain/diff tests.
    fs::write(
        config_dir.join("base.toml"),
        r#"
schema_version = 1
id = "role/dev"

[settings.model]
value = "claude-sonnet"

[[instructions]]
id = "core"
heading = "Core"
content = "Follow repository rules."
"#,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let host_header = addr.to_string();

    let tokens = vec![
        McpTokenRecord {
            token_sha256_hex: sha256_hex(ADMIN_TOKEN.as_bytes()),
            enabled: true,
            principal: agent_dots::McpPrincipal {
                token_id: "admin-1".to_owned(),
                trust_zone: McpTrustZone::InternalService,
                org: "ergondev".to_owned(),
                workspace: "core".to_owned(),
                pod: None,
                agent: "orchestrator".to_owned(),
            },
        },
        McpTokenRecord {
            token_sha256_hex: sha256_hex(WORKER_TOKEN.as_bytes()),
            enabled: true,
            principal: agent_dots::McpPrincipal {
                token_id: "worker-1".to_owned(),
                trust_zone: McpTrustZone::InClusterPod,
                org: "ergondev".to_owned(),
                workspace: "core".to_owned(),
                pod: Some("pod-alpha".to_owned()),
                agent: "worker-rust".to_owned(),
            },
        },
        McpTokenRecord {
            token_sha256_hex: sha256_hex(EXTERNAL_TOKEN.as_bytes()),
            enabled: true,
            principal: agent_dots::McpPrincipal {
                token_id: "ext-1".to_owned(),
                trust_zone: McpTrustZone::ExternalAgent,
                org: "ergondev".to_owned(),
                workspace: "core".to_owned(),
                pod: None,
                agent: "ext-agent".to_owned(),
            },
        },
        McpTokenRecord {
            token_sha256_hex: sha256_hex(DISABLED_TOKEN.as_bytes()),
            enabled: false,
            principal: agent_dots::McpPrincipal {
                token_id: "disabled-1".to_owned(),
                trust_zone: McpTrustZone::InternalService,
                org: "ergondev".to_owned(),
                workspace: "core".to_owned(),
                pod: None,
                agent: "retired".to_owned(),
            },
        },
    ];

    let acl_rules = vec![
        // Admin (pod=None) gets all tools via pod="none".
        McpAclRule {
            id: "allow-admin-all".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["internal_service".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["core".to_owned()],
            pods: vec!["none".to_owned()],
            agents: vec!["orchestrator".to_owned()],
            tools: vec!["*".to_owned()],
            targets: vec!["*".to_owned()],
        },
        // Blanket deny hiding dots_apply from admin to test tools/list filtering.
        McpAclRule {
            id: "deny-admin-apply".to_owned(),
            effect: McpAclEffect::Deny,
            trust_zones: vec!["internal_service".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["core".to_owned()],
            pods: vec!["none".to_owned()],
            agents: vec!["orchestrator".to_owned()],
            tools: vec!["dots_apply".to_owned()],
            targets: vec!["*".to_owned()],
        },
        // Worker pod matches prefix wildcards "pod-*" and "worker-*".
        McpAclRule {
            id: "allow-worker-explain-diff".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["core".to_owned()],
            pods: vec!["pod-*".to_owned()],
            agents: vec!["worker-*".to_owned()],
            tools: vec!["dots_explain".to_owned(), "dots_diff".to_owned()],
            targets: vec!["node:*".to_owned()],
        },
        // Explicit deny overrides allow on node:restricted/*.
        McpAclRule {
            id: "deny-worker-restricted".to_owned(),
            effect: McpAclEffect::Deny,
            trust_zones: vec!["in_cluster_pod".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["core".to_owned()],
            pods: vec!["pod-*".to_owned()],
            agents: vec!["worker-*".to_owned()],
            tools: vec!["dots_explain".to_owned()],
            targets: vec!["node:restricted/*".to_owned()],
        },
        // External agent allowed to call layer writes & sync (server must still enforce trust zone).
        McpAclRule {
            id: "allow-external-repo-attempt".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["external_agent".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["core".to_owned()],
            pods: vec!["*".to_owned()],
            agents: vec!["ext-*".to_owned()],
            tools: vec!["dots_add_memory".to_owned(), "dots_sync_stores".to_owned()],
            targets: vec!["*".to_owned()],
        },
    ];

    let stores = StoreStackConfig {
        stores: vec![
            StoreEntryConfig::LocalFs {
                id: "host".to_owned(),
                path: layer_dir.clone(),
                read_only: false,
                trust_zone: TrustZone::HostTrusted,
            },
            StoreEntryConfig::LocalFs {
                id: "repo".to_owned(),
                path: repo_dir.clone(),
                read_only: false,
                trust_zone: TrustZone::RepoTracked,
            },
        ],
    };

    let config = McpServerConfig {
        allowed_hosts: vec![host_header.clone()],
        allowed_origins: vec!["https://allowed.example".to_owned()],
        max_body_bytes,
        max_concurrent_connections: 128,
        request_timeout_secs: 15,
        drain_timeout_secs: 15,
        rate_limit,
        auth_failure_rate_limit: McpRateLimitConfig {
            max_requests: 50,
            window_secs: 60,
        },
        tokens,
        acl_rules,
        stores,
        config_dir: Some(config_dir),
        overlay_dirs: Vec::new(),
        state_dir: Some(state_dir),
        target_dir: Some(target_dir),
        private_url_patterns: vec!["internal.example.local".to_owned()],
        allowed_secret_refs: Vec::new(),
        max_memory_bytes: 16_000,
        allow_topic_extended_cap: false,
    };

    let audit = MemoryAuditSink::new();
    let server = McpServer::new(
        config,
        Path::new(".").to_path_buf(),
        Vec::new(),
        Path::new(".").to_path_buf(),
        Path::new(".").to_path_buf(),
        Vec::new(),
        Arc::new(audit.clone()),
    )?;

    let server_clone = Arc::clone(&server);
    let handle = thread::spawn(move || {
        let _ = server_clone.serve_listener(listener);
    });

    Ok(TestHarness {
        _tmp: tmp,
        addr,
        host_header,
        audit,
        server,
        layer_dir,
        repo_dir,
        _handle: handle,
    })
}

fn send_raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::result::Result<RawHttpResponse, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr)?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body_part) = raw
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("missing status line")?;
    let status: u16 = status_line
        .split_ascii_whitespace()
        .nth(1)
        .ok_or("missing status code")?
        .parse()?;
    let mut parsed_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(RawHttpResponse {
        status,
        headers: parsed_headers,
        body: body_part.to_owned(),
    })
}

fn post_rpc(
    harness: &TestHarness,
    token: Option<&str>,
    body: &Value,
) -> std::result::Result<RawHttpResponse, Box<dyn std::error::Error>> {
    let auth_header;
    let mut headers = vec![
        ("Host", harness.host_header.as_str()),
        ("Content-Type", "application/json; charset=utf-8"),
        ("MCP-Protocol-Version", "2025-06-18"),
    ];
    if let Some(tok) = token {
        auth_header = format!("Bearer {tok}");
        headers.push(("Authorization", auth_header.as_str()));
    }
    let bytes = serde_json::to_vec(body)?;
    send_raw(harness.addr, "POST", "/mcp", &headers, &bytes)
}

#[test]
fn transport_methods_session_and_preflight_checks() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_harness(McpRateLimitConfig::default(), 256)?;
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
    let init_bytes = serde_json::to_vec(&init)?;

    // GET and DELETE -> 405 + Allow: POST + -32600.
    for method in ["GET", "DELETE"] {
        let resp = send_raw(h.addr, method, "/mcp", &[("Host", &h.host_header)], b"")?;
        assert_eq!(resp.status, 405);
        assert_eq!(resp.headers.get("allow").map(String::as_str), Some("POST"));
        assert_eq!(resp.json()["error"]["code"], -32600);
        assert!(!resp.headers.contains_key("mcp-session-id"));
    }

    // Mcp-Session-Id rejected with 400 / -32600.
    let resp = send_raw(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", &h.host_header),
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "sess-123"),
        ],
        &init_bytes,
    )?;
    assert_eq!(resp.status, 400);
    assert_eq!(resp.json()["error"]["code"], -32600);

    // Invalid Host -> 403 / -32003.
    let resp = send_raw(
        h.addr,
        "POST",
        "/mcp",
        &[("Host", "evil.local"), ("Content-Type", "application/json")],
        &init_bytes,
    )?;
    assert_eq!(resp.status, 403);
    assert_eq!(resp.json()["error"]["code"], -32003);

    // Invalid Origin -> 403 / -32003.
    let resp = send_raw(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", &h.host_header),
            ("Origin", "https://attacker.example"),
            ("Content-Type", "application/json"),
        ],
        &init_bytes,
    )?;
    assert_eq!(resp.status, 403);
    assert_eq!(resp.json()["error"]["code"], -32003);

    // Invalid MCP-Protocol-Version -> 400 / -32600.
    let resp = send_raw(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", &h.host_header),
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2024-01-01"),
        ],
        &init_bytes,
    )?;
    assert_eq!(resp.status, 400);
    assert_eq!(resp.json()["error"]["code"], -32600);

    // Invalid Content-Type -> 415 / -32600.
    let resp = send_raw(
        h.addr,
        "POST",
        "/mcp",
        &[("Host", &h.host_header), ("Content-Type", "text/plain")],
        &init_bytes,
    )?;
    assert_eq!(resp.status, 415);
    assert_eq!(resp.json()["error"]["code"], -32600);

    // Oversized body (> 256 bytes) -> 413 / -32600.
    let big = vec![b'a'; 300];
    let resp = send_raw(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", &h.host_header),
            ("Content-Type", "application/json"),
        ],
        &big,
    )?;
    assert_eq!(resp.status, 413);
    assert_eq!(resp.json()["error"]["code"], -32600);

    Ok(())
}

#[test]
fn auth_and_tools_list_acl_filtering() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_harness(McpRateLimitConfig::default(), 1024 * 1024)?;

    // Missing, invalid, and disabled tokens -> 401 / -32001.
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
    for tok in [None, Some("wrong-token"), Some(DISABLED_TOKEN)] {
        let resp = post_rpc(&h, tok, &init)?;
        assert_eq!(resp.status, 401);
        assert_eq!(resp.json()["error"]["code"], -32001);
    }

    // Initialize succeeds without Mcp-Session-Id header.
    let resp = post_rpc(&h, Some(ADMIN_TOKEN), &init)?;
    assert_eq!(resp.status, 200);
    assert!(!resp.headers.contains_key("mcp-session-id"));
    assert_eq!(resp.json()["result"]["protocolVersion"], "2025-06-18");

    // Admin sees tools minus blanket-denied dots_apply.
    let list_req = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
    let admin_list = post_rpc(&h, Some(ADMIN_TOKEN), &list_req)?;
    assert_eq!(admin_list.status, 200);
    let admin_tools: Vec<String> = admin_list.json()["result"]["tools"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert!(admin_tools.contains(&"dots_list_layers".to_owned()));
    assert!(admin_tools.contains(&"dots_add_memory".to_owned()));
    assert!(!admin_tools.contains(&"dots_apply".to_owned()));

    // Worker only sees dots_explain and dots_diff.
    let worker_list = post_rpc(&h, Some(WORKER_TOKEN), &list_req)?;
    assert_eq!(worker_list.status, 200);
    let worker_tools: Vec<String> = worker_list.json()["result"]["tools"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(worker_tools, vec!["dots_explain", "dots_diff"]);

    // Worker explicit deny on node:restricted/* overrides allow on node:*.
    let denied = post_rpc(
        &h,
        Some(WORKER_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "dots_explain",
                "arguments": { "node": "restricted/secret" }
            }
        }),
    )?;
    assert_eq!(denied.status, 403);
    assert_eq!(denied.json()["error"]["code"], -32003);

    // Worker default deny on dots_list_layers.
    let default_denied = post_rpc(
        &h,
        Some(WORKER_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "dots_list_layers",
                "arguments": {}
            }
        }),
    )?;
    assert_eq!(default_denied.status, 403);
    assert_eq!(default_denied.json()["error"]["code"], -32003);

    Ok(())
}

#[test]
fn authorized_tools_lint_gate_trust_zone_and_audit_redaction()
-> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_harness(McpRateLimitConfig::default(), 1024 * 1024)?;

    // dots_list_layers
    let list_layers = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "dots_list_layers", "arguments": {} }
        }),
    )?;
    assert_eq!(list_layers.status, 200);
    assert_eq!(list_layers.json()["result"]["isError"], false);

    // dots_explain
    let explain = post_rpc(
        &h,
        Some(WORKER_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "dots_explain",
                "arguments": { "node": "role/dev" }
            }
        }),
    )?;
    assert_eq!(explain.status, 200);
    assert_eq!(
        explain.json()["result"]["isError"],
        false,
        "explain failed: {}",
        explain.body
    );
    assert_eq!(
        explain.json()["result"]["structuredContent"]["target_node"],
        "role/dev"
    );

    // dots_diff
    let diff = post_rpc(
        &h,
        Some(WORKER_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "dots_diff",
                "arguments": { "node": "role/dev" }
            }
        }),
    )?;
    assert_eq!(diff.status, 200);
    assert_eq!(diff.json()["result"]["isError"], false);

    // dots_add_memory rejects literal secret leak via lint gate.
    let leak = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "dots_add_memory",
                "arguments": {
                    "layer": "host",
                    "path": "memory/leak.md",
                    "content": "token = ghp_abcdefghijklmnopqrstuvwxyz123456"
                }
            }
        }),
    )?;
    assert_eq!(leak.status, 200);
    assert_eq!(leak.json()["result"]["isError"], true);
    assert!(!h.layer_dir.join("memory/leak.md").exists());

    // dots_add_memory succeeds for clean content.
    let add_ok = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "dots_add_memory",
                "arguments": {
                    "layer": "host",
                    "path": "memory/clean.md",
                    "content": "Always run clippy before pushing."
                }
            }
        }),
    )?;
    assert_eq!(add_ok.status, 200);
    assert_eq!(add_ok.json()["result"]["isError"], false);
    assert!(h.layer_dir.join("memory/clean.md").exists());

    // dots_update_rule succeeds.
    let rule_ok = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "dots_update_rule",
                "arguments": {
                    "layer": "host",
                    "path": "rules/style.md",
                    "content": "Use concise active prose."
                }
            }
        }),
    )?;
    assert_eq!(rule_ok.status, 200);
    assert_eq!(rule_ok.json()["result"]["isError"], false);
    assert!(h.layer_dir.join("rules/style.md").exists());

    // external_agent cannot write to repo_tracked store even if ACL allows tool.
    let ext_write = post_rpc(
        &h,
        Some(EXTERNAL_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": {
                "name": "dots_add_memory",
                "arguments": {
                    "layer": "repo",
                    "path": "memory/bad.md",
                    "content": "external write attempt"
                }
            }
        }),
    )?;
    assert_eq!(ext_write.status, 403);
    assert_eq!(ext_write.json()["error"]["code"], -32003);
    assert!(!h.repo_dir.join("memory/bad.md").exists());

    // dots_sync_stores succeeds for admin.
    let sync = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 17,
            "method": "tools/call",
            "params": {
                "name": "dots_sync_stores",
                "arguments": { "store": "host", "mode": "both" }
            }
        }),
    )?;
    assert_eq!(sync.status, 200);
    assert_eq!(sync.json()["result"]["isError"], false);

    // Audit records never leak raw bearer tokens or SHA-256 digests.
    let audit_json = serde_json::to_string(&h.audit.entries())?;
    assert!(!audit_json.is_empty());
    for raw in [ADMIN_TOKEN, WORKER_TOKEN, EXTERNAL_TOKEN, DISABLED_TOKEN] {
        assert!(!audit_json.contains(raw), "audit log leaked raw token");
        assert!(
            !audit_json.contains(&sha256_hex(raw.as_bytes())),
            "audit log leaked token digest"
        );
    }

    Ok(())
}

#[test]
fn rate_limit_and_draining_responses() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_harness(
        McpRateLimitConfig {
            max_requests: 2,
            window_secs: 60,
        },
        1024 * 1024,
    )?;

    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    assert_eq!(post_rpc(&h, Some(ADMIN_TOKEN), &ping)?.status, 200);
    assert_eq!(post_rpc(&h, Some(ADMIN_TOKEN), &ping)?.status, 200);

    let limited = post_rpc(&h, Some(ADMIN_TOKEN), &ping)?;
    assert_eq!(limited.status, 429);
    assert!(limited.headers.contains_key("retry-after"));
    assert_eq!(limited.json()["error"]["code"], -32029);

    // Draining returns 503 + Retry-After + -32603.
    let drain_resp = h.server.handle_request(&{
        h.server.begin_drain();
        let mut headers = BTreeMap::new();
        headers.insert("host".to_owned(), h.host_header.clone());
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        agent_dots::mcp::HttpRequest {
            method: "POST".to_owned(),
            path: "/mcp".to_owned(),
            authority: None,
            headers,
            body: serde_json::to_vec(&ping)?,
        }
    });
    assert_eq!(drain_resp.status, 503);
    assert_eq!(drain_resp.reason, "Service Unavailable");
    assert!(drain_resp.headers.iter().any(|(k, _)| *k == "Retry-After"));
    let body: Value = serde_json::from_slice(&drain_resp.body)?;
    assert_eq!(body["error"]["code"], -32603);

    Ok(())
}
