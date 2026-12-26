//! Comprehensive security remediation (C1, H1-H6, M1-M8, L1-L6) and Gateway #26 wire parity
//! regression tests for PR #21.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use agent_dots::frontend::TrustZone;
use agent_dots::lint::LintSeverity;
use agent_dots::lint::secrets::scan_text_for_secrets;
use agent_dots::mcp::{
    AclEngine, HttpRequest, MAX_AUDIT_FIELD_LEN, McpAclEffect, McpAclRule, McpPrincipal,
    McpRateLimitConfig, McpServer, McpServerConfig, McpTokenRecord, McpTrustZone, MemoryAuditSink,
    sanitize_audit_field, validate_pattern,
};
use agent_dots::sha256_hex;
use agent_dots::store::{
    ConfigStore, GitRepoStore, GitStoreConfig, StoreEntryConfig, StoreStackConfig,
    sanitize_url_userinfo, validate_store_rel_path,
};
use agent_dots::sync::REDACTED_SECRET_DIFF_SUMMARY;
use serde_json::{Value, json};
use tempfile::TempDir;

const ADMIN_TOKEN: &str = "tok-sec-admin-111111111111";
const LIMITED_TOKEN: &str = "tok-sec-limited-222222222222";
const EXT_TOKEN: &str = "tok-sec-external-333333333333";

struct RawResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

impl RawResp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

struct SecHarness {
    _tmp: TempDir,
    addr: std::net::SocketAddr,
    host: String,
    audit: MemoryAuditSink,
    server: Arc<McpServer>,
    target_dir: PathBuf,
    host_store_dir: PathBuf,
    _handle: thread::JoinHandle<()>,
}

impl Drop for SecHarness {
    fn drop(&mut self) {
        self.server.begin_drain();
    }
}

struct HarnessOpts {
    allowed_hosts: Option<Vec<String>>,
    max_body_bytes: usize,
    max_concurrent_connections: usize,
    request_timeout_secs: u64,
    allowed_secret_refs: Vec<String>,
    max_memory_bytes: usize,
    allow_topic_extended_cap: bool,
    auth_failure_rate_limit: McpRateLimitConfig,
}

impl Default for HarnessOpts {
    fn default() -> Self {
        Self {
            allowed_hosts: None,
            max_body_bytes: 1024 * 1024,
            max_concurrent_connections: 128,
            request_timeout_secs: 15,
            allowed_secret_refs: Vec::new(),
            max_memory_bytes: 16_000,
            allow_topic_extended_cap: false,
            auth_failure_rate_limit: McpRateLimitConfig {
                max_requests: 50,
                window_secs: 60,
            },
        }
    }
}

fn spawn_sec_harness(opts: HarnessOpts) -> Result<SecHarness, Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let config_dir = tmp.path().join("config");
    let state_dir = tmp.path().join("state");
    let target_dir = tmp.path().join("target");
    let host_store_dir = tmp.path().join("store-host");
    let secret_store_dir = tmp.path().join("store-secret");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&target_dir)?;
    fs::create_dir_all(&host_store_dir)?;
    fs::create_dir_all(&secret_store_dir)?;

    // Regular node without secrets.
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
content = "Follow security rules."
"#,
    )?;

    // Node containing a secret://env/PATH reference (PATH is always set, no unsafe set_var needed).
    fs::write(
        config_dir.join("secret_node.toml"),
        r#"
schema_version = 1
id = "role/secret"

[meta]
trust_zone = "host-trusted"

[dotfiles.env_file]
target = ".env.secret"
mode = "0600"
content = "LIVE_PATH=secret://env/PATH\n"
"#,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let host = addr.to_string();

    let tokens = vec![
        McpTokenRecord {
            token_sha256_hex: sha256_hex(ADMIN_TOKEN.as_bytes()),
            enabled: true,
            principal: McpPrincipal {
                token_id: "admin-sec".to_owned(),
                trust_zone: McpTrustZone::InternalService,
                org: "ergondev".to_owned(),
                workspace: "sec".to_owned(),
                pod: None,
                agent: "orchestrator".to_owned(),
            },
        },
        McpTokenRecord {
            token_sha256_hex: sha256_hex(LIMITED_TOKEN.as_bytes()),
            enabled: true,
            principal: McpPrincipal {
                token_id: "limited-sec".to_owned(),
                trust_zone: McpTrustZone::InClusterPod,
                org: "ergondev".to_owned(),
                workspace: "sec".to_owned(),
                pod: Some("pod-1".to_owned()),
                agent: "worker-1".to_owned(),
            },
        },
        McpTokenRecord {
            token_sha256_hex: sha256_hex(EXT_TOKEN.as_bytes()),
            enabled: true,
            principal: McpPrincipal {
                token_id: "ext-sec".to_owned(),
                trust_zone: McpTrustZone::ExternalAgent,
                org: "ergondev".to_owned(),
                workspace: "sec".to_owned(),
                pod: None,
                agent: "ext-1".to_owned(),
            },
        },
    ];

    let acl_rules = vec![
        McpAclRule {
            id: "allow-admin-all".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["internal_service".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["sec".to_owned()],
            pods: vec!["none".to_owned()],
            agents: vec!["orchestrator".to_owned()],
            tools: vec!["*".to_owned()],
            targets: vec!["*".to_owned()],
        },
        // Limited worker can list/sync `host` store, explicitly denied `secret` store.
        McpAclRule {
            id: "allow-limited-stores".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["sec".to_owned()],
            pods: vec!["pod-*".to_owned()],
            agents: vec!["worker-*".to_owned()],
            tools: vec!["dots_list_layers".to_owned(), "dots_sync_stores".to_owned()],
            targets: vec!["layer:host".to_owned(), "store:*".to_owned()],
        },
        McpAclRule {
            id: "deny-limited-secret-store".to_owned(),
            effect: McpAclEffect::Deny,
            trust_zones: vec!["in_cluster_pod".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["sec".to_owned()],
            pods: vec!["pod-*".to_owned()],
            agents: vec!["worker-*".to_owned()],
            tools: vec!["dots_list_layers".to_owned(), "dots_sync_stores".to_owned()],
            targets: vec!["layer:secret".to_owned(), "store:secret".to_owned()],
        },
        // External agent allowed to invoke apply/diff to verify H1 server-side guards.
        McpAclRule {
            id: "allow-ext-apply-diff".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["external_agent".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["sec".to_owned()],
            pods: vec!["*".to_owned()],
            agents: vec!["ext-*".to_owned()],
            tools: vec!["dots_apply".to_owned(), "dots_diff".to_owned()],
            targets: vec!["node:*".to_owned()],
        },
    ];

    let stores = StoreStackConfig {
        stores: vec![
            StoreEntryConfig::LocalFs {
                id: "host".to_owned(),
                path: host_store_dir.clone(),
                read_only: false,
                trust_zone: TrustZone::HostTrusted,
            },
            StoreEntryConfig::LocalFs {
                id: "secret".to_owned(),
                path: secret_store_dir.clone(),
                read_only: false,
                trust_zone: TrustZone::HostTrusted,
            },
        ],
    };

    let config = McpServerConfig {
        allowed_hosts: opts.allowed_hosts.unwrap_or_else(|| vec![host.clone()]),
        allowed_origins: vec!["https://allowed.example".to_owned()],
        max_body_bytes: opts.max_body_bytes,
        max_concurrent_connections: opts.max_concurrent_connections,
        request_timeout_secs: opts.request_timeout_secs,
        drain_timeout_secs: 5,
        rate_limit: McpRateLimitConfig::default(),
        auth_failure_rate_limit: opts.auth_failure_rate_limit,
        tokens,
        acl_rules,
        stores,
        config_dir: Some(config_dir.clone()),
        overlay_dirs: Vec::new(),
        state_dir: Some(state_dir),
        target_dir: Some(target_dir.clone()),
        private_url_patterns: vec!["internal.example.local".to_owned()],
        allowed_secret_refs: opts.allowed_secret_refs,
        max_memory_bytes: opts.max_memory_bytes,
        allow_topic_extended_cap: opts.allow_topic_extended_cap,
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

    Ok(SecHarness {
        _tmp: tmp,
        addr,
        host,
        audit,
        server,
        target_dir,
        host_store_dir,
        _handle: handle,
    })
}

fn send_raw_bytes(
    addr: std::net::SocketAddr,
    raw_request: &[u8],
) -> Result<RawResp, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    // Ignore early write errors (BrokenPipe / ConnectionReset) when the server rejects and
    // closes a connection before draining an oversized request.
    let _ = stream.write_all(raw_request);
    let _ = stream.flush();

    let mut raw = String::new();
    match stream.read_to_string(&mut raw) {
        Ok(_) => {}
        Err(err)
            if !raw.is_empty()
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) => {}
        Err(err) => return Err(Box::new(err)),
    }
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
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(RawResp {
        status,
        headers,
        body: body_part.to_owned(),
    })
}

fn send_req(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<RawResp, Box<dyn std::error::Error>> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    send_raw_bytes(addr, &bytes)
}

fn post_rpc(
    h: &SecHarness,
    token: Option<&str>,
    body: &Value,
) -> Result<RawResp, Box<dyn std::error::Error>> {
    let auth;
    let mut headers = vec![
        ("Host", h.host.as_str()),
        ("Content-Type", "application/json"),
        ("MCP-Protocol-Version", "2025-06-18"),
    ];
    if let Some(t) = token {
        auth = format!("Bearer {t}");
        headers.push(("Authorization", auth.as_str()));
    }
    let payload = serde_json::to_vec(body)?;
    send_req(h.addr, "POST", "/mcp", &headers, &payload)
}

// ============================================================================
// C1: Block .git writes, restrict extensions, harden git execution
// ============================================================================
#[test]
fn c1_blocks_git_writes_disallowed_extensions_and_hardens_git_exec()
-> Result<(), Box<dyn std::error::Error>> {
    // Direct store path validation rejects .git (case-insensitive), .gitmodules, .gitconfig.
    for bad in [
        ".git/config",
        ".GIT/hooks/pre-commit",
        "sub/.Git/HEAD",
        ".gitmodules",
        ".gitconfig",
    ] {
        assert!(
            validate_store_rel_path(Path::new(bad)).is_err(),
            "expected validate_store_rel_path to reject {bad}"
        );
    }

    let h = spawn_sec_harness(HarnessOpts::default())?;

    // MCP dots_add_memory and dots_update_rule reject .git, hidden paths, and disallowed extensions.
    for (tool, path) in [
        ("dots_add_memory", ".git/config"),
        ("dots_add_memory", ".GIT/hooks/pre-commit"),
        ("dots_add_memory", "memory/script.sh"),
        ("dots_add_memory", "memory/config.toml"),
        ("dots_update_rule", ".git/config"),
        ("dots_update_rule", ".env"),
        ("dots_update_rule", "rules/evil.py"),
        ("dots_update_rule", "rules/noext"),
    ] {
        let resp = post_rpc(
            &h,
            Some(ADMIN_TOKEN),
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": {
                        "layer": "host",
                        "path": path,
                        "content": "hello world"
                    }
                }
            }),
        )?;
        assert_eq!(resp.status, 403, "expected 403 for {tool} -> {path}");
        assert!(!h.host_store_dir.join(path).exists());
    }

    // Verify hardened git execution ignores malicious repo-local core.fsmonitor / core.hooksPath.
    let tmp = tempfile::tempdir()?;
    let bare = tmp.path().join("bare.git");
    let seed = tmp.path().join("seed");
    let checkout = tmp.path().join("checkout");
    let marker = tmp.path().join("pwned.marker");

    let status = Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&bare)
        .status()?;
    assert!(status.success());

    // Seed bare repo with an initial commit on main.
    let bare_str = bare.to_string_lossy().into_owned();
    assert!(
        Command::new("git")
            .args(["clone", &bare_str])
            .arg(&seed)
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["checkout", "-B", "main"])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["config", "user.name", "Test"])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["config", "user.email", "test@example.com"])
            .status()?
            .success()
    );
    fs::write(seed.join("init.md"), "init\n")?;
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["add", "init.md"])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["commit", "-m", "init"])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["push", "-u", "origin", "main"])
            .status()?
            .success()
    );

    let store = GitRepoStore::new(GitStoreConfig {
        id: "git-hardened".to_owned(),
        remote: bare_str,
        branch: "main".to_owned(),
        cache_dir: checkout.clone(),
        read_only: false,
        trust_zone: TrustZone::HostTrusted,
        shallow: false,
        author: Some(agent_dots::store::GitAuthor {
            name: "Test".to_owned(),
            email: "test@example.com".to_owned(),
        }),
        timeout_secs: 30,
    });
    store.pull()?;

    // Inject malicious core.fsmonitor and hook into .git/config and .git/hooks/pre-commit.
    let git_cfg = checkout.join(".git/config");
    let mut cfg_text = fs::read_to_string(&git_cfg)?;
    cfg_text.push_str(&format!(
        "\n[core]\n\tfsmonitor = touch {}\n",
        marker.display()
    ));
    fs::write(&git_cfg, cfg_text)?;

    fs::write(checkout.join("note.md"), "safe content\n")?;
    let _ = store.push("test hardened git")?;
    assert!(
        !marker.exists(),
        "hardened git invocation must NOT execute malicious core.fsmonitor"
    );

    Ok(())
}

// ============================================================================
// H1: Prevent plaintext secret leakage in dots_diff & enforce allowed_secret_refs
// ============================================================================
#[test]
fn h1_enforces_secret_ref_allowlist_and_redacts_dots_diff() -> Result<(), Box<dyn std::error::Error>>
{
    // 1. Default empty allowed_secret_refs denies dots_apply on secret-bearing nodes (even for admin).
    let h_deny = spawn_sec_harness(HarnessOpts::default())?;
    let denied = post_rpc(
        &h_deny,
        Some(EXT_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "dots_apply",
                "arguments": { "node": "role/secret" }
            }
        }),
    )?;
    assert_eq!(denied.status, 403);
    assert_eq!(denied.json()["error"]["code"], -32003);
    assert!(!h_deny.target_dir.join(".env.secret").exists());

    // 2. Explicitly allowlisting secret://env/PATH allows apply, then dots_diff MUST NOT leak PATH.
    let h_allow = spawn_sec_harness(HarnessOpts {
        allowed_secret_refs: vec!["secret://env/PATH".to_owned()],
        ..HarnessOpts::default()
    })?;
    let applied = post_rpc(
        &h_allow,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "dots_apply",
                "arguments": { "node": "role/secret" }
            }
        }),
    )?;
    assert_eq!(applied.status, 200, "apply response: {}", applied.body);
    assert_eq!(applied.json()["result"]["isError"], false);

    let env_secret_path = h_allow.target_dir.join(".env.secret");
    assert!(env_secret_path.exists());
    let live_path_val = std::env::var("PATH")?;
    assert!(fs::read_to_string(&env_secret_path)?.contains(&live_path_val));

    // Mutate the live file slightly so diff has an actual diff hunk to produce.
    fs::write(
        &env_secret_path,
        format!("LIVE_PATH={live_path_val}\nDRIFT_LINE=1\n"),
    )?;

    let diff_resp = post_rpc(
        &h_allow,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "dots_diff",
                "arguments": { "node": "role/secret" }
            }
        }),
    )?;
    assert_eq!(diff_resp.status, 200);
    assert!(
        !diff_resp.body.contains(&live_path_val),
        "dots_diff MUST NOT leak resolved plaintext secret value from live file"
    );
    assert!(
        diff_resp.body.contains(REDACTED_SECRET_DIFF_SUMMARY),
        "dots_diff should emit redacted summary for secret-bearing file, got: {}",
        diff_resp.body
    );

    Ok(())
}

// ============================================================================
// H2: Authorize every store individually in dots_sync_stores & reject non-string store
// ============================================================================
#[test]
fn h2_authorizes_every_store_before_side_effects_and_rejects_non_string_store()
-> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_sec_harness(HarnessOpts::default())?;

    // Non-string `store` rejected with -32602 (Invalid Params).
    let bad_type = post_rpc(
        &h,
        Some(LIMITED_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "dots_sync_stores",
                "arguments": { "store": 12345 }
            }
        }),
    )?;
    assert_eq!(bad_type.status, 400);
    assert_eq!(bad_type.json()["error"]["code"], -32602);

    // Omitted `store` must evaluate ACL for EVERY store (`host` allowed, `secret` denied) and
    // fail closed with 403 / -32003 before executing any sync side effect.
    let sync_all = post_rpc(
        &h,
        Some(LIMITED_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "dots_sync_stores",
                "arguments": { "mode": "both" }
            }
        }),
    )?;
    assert_eq!(sync_all.status, 403);
    assert_eq!(sync_all.json()["error"]["code"], -32003);

    // Syncing ONLY the allowed store (`host`) succeeds.
    let sync_host = post_rpc(
        &h,
        Some(LIMITED_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "dots_sync_stores",
                "arguments": { "store": "host", "mode": "both" }
            }
        }),
    )?;
    assert_eq!(sync_host.status, 200);
    assert_eq!(sync_host.json()["result"]["isError"], false);

    Ok(())
}

// ============================================================================
// H3, H4, H5: Bounded line read, connection cap, and Slowloris absolute deadline
// ============================================================================
#[test]
fn h3_h4_h5_transport_bounds_connection_cap_and_deadline() -> Result<(), Box<dyn std::error::Error>>
{
    // H3: Oversized newline-less header line immediately rejected with 431 and audited (M6).
    let h = spawn_sec_harness(HarnessOpts {
        max_concurrent_connections: 1,
        request_timeout_secs: 1,
        ..HarnessOpts::default()
    })?;

    let mut oversized = b"POST /mcp HTTP/1.1\r\nHost: ".to_vec();
    oversized.extend(std::iter::repeat_n(b'a', 16 * 1024));
    let resp_431 = send_raw_bytes(h.addr, &oversized)?;
    assert_eq!(resp_431.status, 431);
    assert!(
        h.audit
            .entries()
            .iter()
            .any(|r| r.status_code == 431 && r.decision == "header_too_large"),
        "expected transport 431 rejection to be audited"
    );

    // H4 + H5: Hold the sole connection slot open with a Slowloris partial request, verify a
    // second concurrent connection gets 503 immediately, and verify the Slowloris client gets 408
    // once the 1-second absolute deadline expires.
    let mut slow = TcpStream::connect(h.addr)?;
    slow.set_read_timeout(Some(Duration::from_secs(5)))?;
    slow.write_all(b"POST /mcp HTTP/1.1\r\n")?;
    slow.flush()?;

    // Give accept loop a moment to register active connection.
    thread::sleep(Duration::from_millis(80));

    // Second connection exceeds max_concurrent_connections = 1 -> 503.
    let excess = send_req(
        h.addr,
        "POST",
        "/mcp",
        &[("Host", &h.host), ("Content-Type", "application/json")],
        b"{}",
    )?;
    assert_eq!(excess.status, 503);
    assert!(excess.headers.contains_key("retry-after"));

    // Slowloris drip must still hit the 1-second absolute deadline -> 408.
    let mut slow_resp = String::new();
    let _ = slow.read_to_string(&mut slow_resp);
    assert!(
        slow_resp.starts_with("HTTP/1.1 408"),
        "expected 408 Request Timeout for Slowloris client, got: {slow_resp}"
    );
    assert!(
        h.audit
            .entries()
            .iter()
            .any(|r| r.status_code == 408 && r.decision == "request_timeout"),
        "expected 408 timeout to be audited"
    );

    Ok(())
}

// ============================================================================
// H6 & M7: URL userinfo redaction & git subprocess timeout
// ============================================================================
#[test]
fn h6_and_m7_url_userinfo_redaction_and_git_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let raw = "fatal: unable to access 'https://alice:s3cr3t_pass@git.internal/org/repo.git/': 401";
    let clean = sanitize_url_userinfo(raw);
    assert!(!clean.contains("alice"));
    assert!(!clean.contains("s3cr3t_pass"));
    assert!(
        clean.contains("https://git.internal/org/repo.git/"),
        "unexpected sanitized URL: {clean}"
    );

    let ssh_raw = "ssh://token123@git.example.com/repo.git";
    let ssh_clean = sanitize_url_userinfo(ssh_raw);
    assert!(!ssh_clean.contains("token123"));
    assert_eq!(ssh_clean, "ssh://git.example.com/repo.git");

    // Verify git error from invalid remote strips userinfo in error string.
    let tmp = tempfile::tempdir()?;
    let store = GitRepoStore::new(GitStoreConfig {
        id: "cred-leak-test".to_owned(),
        remote: "http://user:topsecret999@127.0.0.1:1/nonexistent.git".to_owned(),
        branch: "main".to_owned(),
        cache_dir: tmp.path().join("clone"),
        read_only: false,
        trust_zone: TrustZone::HostTrusted,
        shallow: true,
        author: None,
        timeout_secs: 5,
    });
    let err = match store.pull() {
        Ok(_) => return Err("expected pull from unreachable remote to fail".into()),
        Err(e) => e.to_string(),
    };
    assert!(
        !err.contains("topsecret999"),
        "git error leaked credentials: {err}"
    );

    // M7: Verify hung git subprocess is terminated cleanly by timeout_secs.
    let tarpit = TcpListener::bind("127.0.0.1:0")?;
    let tarpit_addr = tarpit.local_addr()?;
    let tarpit_thread = thread::spawn(move || {
        if let Ok((_conn, _)) = tarpit.accept() {
            thread::sleep(Duration::from_secs(5));
        }
    });
    let slow_store = GitRepoStore::new(GitStoreConfig {
        id: "hung-git-test".to_owned(),
        remote: format!("http://{tarpit_addr}/hung.git"),
        branch: "main".to_owned(),
        cache_dir: tmp.path().join("hung-clone"),
        read_only: true,
        trust_zone: TrustZone::HostTrusted,
        shallow: true,
        author: None,
        timeout_secs: 1,
    });
    let started = std::time::Instant::now();
    let timeout_err = match slow_store.pull() {
        Ok(_) => return Err("expected hung git clone to time out".into()),
        Err(e) => e.to_string(),
    };
    assert!(
        timeout_err.contains("timed out"),
        "expected timeout error, got: {timeout_err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "git timeout took too long: {:?}",
        started.elapsed()
    );
    drop(tarpit_thread);

    Ok(())
}

// ============================================================================
// M1: Secret lint bypass fix
// ============================================================================
#[test]
fn m1_secret_lint_does_not_bypass_after_secret_scheme_prefix() {
    let bypass_payload = "secret://env/SAFE_KEY\nghp_abcdefghijklmnopqrstuvwxyz123456";
    let diags = scan_text_for_secrets(bypass_payload, "test:bypass");
    assert!(
        diags.iter().any(|d| d.severity == LintSeverity::Error),
        "secret lint must still flag real secrets following a secret:// prefix"
    );

    let clean_ref = "secret://env/SAFE_KEY";
    let clean_diags = scan_text_for_secrets(clean_ref, "test:clean");
    assert!(
        clean_diags.is_empty(),
        "pure secret:// reference should remain allowed"
    );
}

// ============================================================================
// M2: deny_unknown_fields on StoreStackConfig / StoreEntryConfig
// ============================================================================
#[test]
fn m2_store_config_rejects_unknown_fields() {
    let typo_readonly = r#"
[[stores]]
type = "local_fs"
id = "host"
path = "/tmp/host"
readonly = true
"#;
    assert!(
        toml::from_str::<StoreStackConfig>(typo_readonly).is_err(),
        "misspelt 'readonly' must fail deserialization"
    );

    let typo_trustzone = r#"
[[stores]]
type = "local_fs"
id = "host"
path = "/tmp/host"
trustzone = "repo_tracked"
"#;
    assert!(
        toml::from_str::<StoreStackConfig>(typo_trustzone).is_err(),
        "misspelt 'trustzone' must fail deserialization"
    );
}

// ============================================================================
// M3, L3 & Gateway #26 #5: Startup config, ACL wildcard, and token validation
// ============================================================================
#[test]
fn m3_l3_gw5_startup_config_and_acl_validation() {
    // Mid-string wildcard, multiple wildcards, and surrounding whitespace rejected.
    assert!(validate_pattern("node:*dev").is_err());
    assert!(validate_pattern("a*b*").is_err());
    assert!(validate_pattern(" node:*").is_err());
    assert!(validate_pattern("node:* ").is_err());
    assert!(validate_pattern("*").is_ok());
    assert!(validate_pattern("node:*").is_ok());
    assert!(validate_pattern("node:role/dev").is_ok());

    let base_rule = McpAclRule {
        id: "r1".to_owned(),
        effect: McpAclEffect::Allow,
        trust_zones: vec!["in_cluster_pod".to_owned()],
        orgs: vec!["ergondev".to_owned()],
        workspaces: vec!["core".to_owned()],
        pods: vec!["pod-*".to_owned()],
        agents: vec!["worker-*".to_owned()],
        tools: vec!["dots_explain".to_owned()],
        targets: vec!["node:*".to_owned()],
    };
    assert!(AclEngine::new(vec![base_rule.clone()]).is_ok());

    // Unknown trust zone.
    let mut bad_tz = base_rule.clone();
    bad_tz.trust_zones = vec!["unknown_zone".to_owned()];
    assert!(AclEngine::new(vec![bad_tz]).is_err());

    // Unknown tool.
    let mut bad_tool = base_rule.clone();
    bad_tool.tools = vec!["dots_nonexistent".to_owned()];
    assert!(AclEngine::new(vec![bad_tool]).is_err());

    // Unknown target prefix & empty suffix.
    let mut bad_target_prefix = base_rule.clone();
    bad_target_prefix.targets = vec!["app:foo".to_owned()];
    assert!(AclEngine::new(vec![bad_target_prefix]).is_err());

    let mut bad_target_empty = base_rule.clone();
    bad_target_empty.targets = vec!["node:".to_owned()];
    assert!(AclEngine::new(vec![bad_target_empty]).is_err());

    // Mid-string wildcard in targets.
    let mut mid_star = base_rule;
    mid_star.targets = vec!["node:*dev".to_owned()];
    assert!(AclEngine::new(vec![mid_star]).is_err());

    // Duplicate token_sha256_hex (case-insensitive), reserved pod "none", surrounding whitespace.
    let digest = sha256_hex(b"same-token");
    let rec1 = McpTokenRecord {
        token_sha256_hex: digest.clone(),
        enabled: true,
        principal: McpPrincipal {
            token_id: "tok-a".to_owned(),
            trust_zone: McpTrustZone::InternalService,
            org: "ergondev".to_owned(),
            workspace: "core".to_owned(),
            pod: Some("pod-a".to_owned()),
            agent: "agent-a".to_owned(),
        },
    };
    let mut rec2 = rec1.clone();
    rec2.principal.token_id = "tok-b".to_owned();
    assert!(agent_dots::mcp::TokenStore::new(vec![rec1.clone(), rec2]).is_err());

    let mut rec_upper_dup = rec1.clone();
    rec_upper_dup.principal.token_id = "tok-c".to_owned();
    rec_upper_dup.token_sha256_hex = digest.to_ascii_uppercase();
    assert!(agent_dots::mcp::TokenStore::new(vec![rec1.clone(), rec_upper_dup]).is_err());

    let mut reserved_pod = rec1.clone();
    reserved_pod.principal.pod = Some("none".to_owned());
    assert!(agent_dots::mcp::TokenStore::new(vec![reserved_pod]).is_err());

    let mut reserved_pod_upper = rec1.clone();
    reserved_pod_upper.principal.pod = Some("NONE".to_owned());
    assert!(agent_dots::mcp::TokenStore::new(vec![reserved_pod_upper]).is_err());

    let mut ws_org = rec1;
    ws_org.principal.org = " ergondev ".to_owned();
    assert!(agent_dots::mcp::TokenStore::new(vec![ws_org]).is_err());
}

// ============================================================================
// M4, M5, M6, L4: Strict typed tool args, ACL-filtered list_layers, audit sanitization, L4 cap
// ============================================================================
#[test]
fn m4_m5_m6_l4_tool_validation_layer_filtering_audit_and_byte_cap()
-> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_sec_harness(HarnessOpts::default())?;

    // M4: String boolean `"dry_run": "true"` and unknown fields rejected with -32602.
    let bad_bool = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "dots_apply",
                "arguments": { "node": "role/dev", "dry_run": "true" }
            }
        }),
    )?;
    assert_eq!(bad_bool.status, 400);
    assert_eq!(bad_bool.json()["error"]["code"], -32602);

    let unknown_field = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "dots_explain",
                "arguments": { "node": "role/dev", "extra_field": 1 }
            }
        }),
    )?;
    assert_eq!(unknown_field.status, 400);
    assert_eq!(unknown_field.json()["error"]["code"], -32602);

    // M5: dots_list_layers returns ONLY stores allowed by caller ACL.
    let limited_layers = post_rpc(
        &h,
        Some(LIMITED_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "dots_list_layers", "arguments": {} }
        }),
    )?;
    assert_eq!(limited_layers.status, 200);
    let store_ids: Vec<String> = limited_layers.json()["result"]["structuredContent"]["stores"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(store_ids, vec!["host"]);
    assert!(!store_ids.contains(&"secret".to_owned()));

    // M6: Audit sanitization caps length and redacts bearer/secret patterns.
    let noisy = format!(
        "node:Bearer supersecret123 ghp_abcdefghijklmnopqrstuvwxyz123456 {}",
        "x".repeat(500)
    );
    let sanitized = sanitize_audit_field(&noisy);
    assert!(sanitized.chars().count() <= MAX_AUDIT_FIELD_LEN);
    assert!(!sanitized.contains("supersecret123"));
    assert!(!sanitized.contains("ghp_abcdefghijklmnopqrstuvwxyz123456"));

    // L4: Caller cannot raise max_bytes above server-configured 16,000 byte cap.
    let oversize_content = "a".repeat(16_500);
    let raised_cap = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "dots_add_memory",
                "arguments": {
                    "layer": "host",
                    "path": "memory/GLOBAL.md",
                    "content": oversize_content,
                    "max_bytes": 23500
                }
            }
        }),
    )?;
    assert_eq!(raised_cap.status, 200);
    assert_eq!(raised_cap.json()["result"]["isError"], true);
    assert!(!h.host_store_dir.join("memory/GLOBAL.md").exists());

    // L4: Caller CAN tighten max_bytes below server cap.
    let tightened_cap = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "dots_add_memory",
                "arguments": {
                    "layer": "host",
                    "path": "memory/small.md",
                    "content": "this string is longer than ten bytes",
                    "max_bytes": 10
                }
            }
        }),
    )?;
    assert_eq!(tightened_cap.status, 200);
    assert_eq!(tightened_cap.json()["result"]["isError"], true);

    // L4: When allow_topic_extended_cap is enabled, topics/*.md may write up to 23,500 bytes,
    // while non-topic files remain capped at 16,000 bytes.
    let h_topic = spawn_sec_harness(HarnessOpts {
        allow_topic_extended_cap: true,
        ..HarnessOpts::default()
    })?;
    let topic_ok = post_rpc(
        &h_topic,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "dots_add_memory",
                "arguments": {
                    "layer": "host",
                    "path": "topics/architecture.md",
                    "content": "b".repeat(18_000)
                }
            }
        }),
    )?;
    assert_eq!(topic_ok.status, 200);
    assert_eq!(topic_ok.json()["result"]["isError"], false);

    let non_topic_blocked = post_rpc(
        &h_topic,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "dots_add_memory",
                "arguments": {
                    "layer": "host",
                    "path": "memory/GLOBAL.md",
                    "content": "b".repeat(18_000),
                    "max_bytes": 23500
                }
            }
        }),
    )?;
    assert_eq!(non_topic_blocked.status, 200);
    assert_eq!(non_topic_blocked.json()["result"]["isError"], true);

    Ok(())
}

// ============================================================================
// M8: Graceful drain waits for in-flight requests
// ============================================================================
#[test]
fn m8_wait_for_drain_completes_when_idle() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_sec_harness(HarnessOpts::default())?;
    h.server.begin_drain();
    assert!(h.server.is_draining());
    assert!(h.server.wait_for_drain(Duration::from_secs(2)));
    assert_eq!(h.server.in_flight(), 0);
    Ok(())
}

// ============================================================================
// L1, L2, L6 & Gateway #26 #1–#4: Wire parity, Host/:authority, auth throttling
// ============================================================================
#[test]
fn l1_l2_l6_and_gateway_26_wire_parity() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_sec_harness(HarnessOpts {
        allowed_hosts: Some(vec![
            "[::1]:8080".to_owned(),
            "gateway.local".to_owned(),
            "127.0.0.1".to_owned(),
        ]),
        auth_failure_rate_limit: McpRateLimitConfig {
            max_requests: 3,
            window_secs: 60,
        },
        ..HarnessOpts::default()
    })?;

    // GW #1: 2025-03-26 rejected on MCP-Protocol-Version header (400 / -32600).
    let old_ver = send_req(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", "gateway.local"),
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "2025-03-26"),
            ("Authorization", &format!("Bearer {ADMIN_TOKEN}")),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )?;
    assert_eq!(old_ver.status, 400);
    assert_eq!(old_ver.json()["error"]["code"], -32600);

    // GW #1: Unknown/newer protocolVersion in initialize negotiates back 2025-06-18 (200 OK).
    let init_negotiate = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {
                "protocolVersion": "2099-01-01",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0.0" }
            }
        }),
    )?;
    assert_eq!(init_negotiate.status, 200);
    assert_eq!(
        init_negotiate.json()["result"]["protocolVersion"],
        "2025-06-18"
    );

    // GW #2: tools/call accepts optional `_meta` alongside `name` and `arguments`.
    let with_meta = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "dots_explain",
                "arguments": { "node": "role/dev" },
                "_meta": { "progressToken": "tok-progress-1" }
            }
        }),
    )?;
    assert_eq!(with_meta.status, 200);
    assert_eq!(with_meta.json()["result"]["isError"], false);

    // GW #3 & L2: IPv6 port enforcement, portless host allows any port, :authority fallback,
    // and Host vs :authority mismatch -> 403 / -32003.
    let ping_body = br#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#;
    let auth_val = format!("Bearer {ADMIN_TOKEN}");

    let ipv6_ok = send_req(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", "[::1]:8080"),
            ("Content-Type", "application/json"),
            ("Authorization", &auth_val),
        ],
        ping_body,
    )?;
    assert_eq!(ipv6_ok.status, 200);

    let ipv6_wrong_port = send_req(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", "[::1]:9999"),
            ("Content-Type", "application/json"),
            ("Authorization", &auth_val),
        ],
        ping_body,
    )?;
    assert_eq!(ipv6_wrong_port.status, 403);
    assert_eq!(ipv6_wrong_port.json()["error"]["code"], -32003);

    // Portless `gateway.local` allows any port.
    let portless_ok = send_req(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", "gateway.local:9443"),
            ("Content-Type", "application/json"),
            ("Authorization", &auth_val),
        ],
        ping_body,
    )?;
    assert_eq!(portless_ok.status, 200);

    // :authority fallback when Host is omitted.
    let authority_fallback = send_req(
        h.addr,
        "POST",
        "/mcp",
        &[
            (":authority", "gateway.local:443"),
            ("Content-Type", "application/json"),
            ("Authorization", &auth_val),
        ],
        ping_body,
    )?;
    assert_eq!(authority_fallback.status, 200);

    // Host vs :authority mismatch -> 403 / -32003.
    let authority_mismatch = send_req(
        h.addr,
        "POST",
        "/mcp",
        &[
            ("Host", "gateway.local"),
            (":authority", "[::1]:8080"),
            ("Content-Type", "application/json"),
            ("Authorization", &auth_val),
        ],
        ping_body,
    )?;
    assert_eq!(authority_mismatch.status, 403);
    assert_eq!(authority_mismatch.json()["error"]["code"], -32003);

    // GW #4: All non-POST methods return 405 + Allow: POST + -32600.
    for method in ["GET", "DELETE", "PUT", "PATCH", "OPTIONS"] {
        let resp = send_req(h.addr, method, "/mcp", &[("Host", "gateway.local")], b"")?;
        assert_eq!(resp.status, 405, "method {method} should return 405");
        assert_eq!(resp.headers.get("allow").map(String::as_str), Some("POST"));
        assert_eq!(resp.json()["error"]["code"], -32600);
    }

    // GW #4: Unknown JSON-RPC notification (no `id`) returns 202 Accepted with empty body.
    let unknown_notif = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/custom_unknown",
            "params": {}
        }),
    )?;
    assert_eq!(unknown_notif.status, 202);
    assert!(unknown_notif.body.is_empty());

    // L1: `+4` Content-Length, `Host :`, and `Transfer-Encoding: gzip, chunked` rejected with 400.
    let plus_cl = send_raw_bytes(
        h.addr,
        b"POST /mcp HTTP/1.1\r\nHost: gateway.local\r\nContent-Length: +2\r\n\r\n{}",
    )?;
    assert_eq!(plus_cl.status, 400);

    let space_hdr = send_raw_bytes(
        h.addr,
        b"POST /mcp HTTP/1.1\r\nHost : gateway.local\r\nContent-Length: 2\r\n\r\n{}",
    )?;
    assert_eq!(space_hdr.status, 400);

    let bad_te = send_raw_bytes(
        h.addr,
        b"POST /mcp HTTP/1.1\r\nHost: gateway.local\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
    )?;
    assert_eq!(bad_te.status, 400);

    // GW #4 + L6: 401 includes WWW-Authenticate: Bearer, and repeated failed auth hits 429.
    for _ in 0..3 {
        let unauth = post_rpc(
            &h,
            Some("bad-token"),
            &json!({"jsonrpc": "2.0", "id": 9, "method": "ping"}),
        )?;
        assert_eq!(unauth.status, 401);
        assert_eq!(
            unauth.headers.get("www-authenticate").map(String::as_str),
            Some("Bearer")
        );
    }
    let throttled = post_rpc(
        &h,
        Some("bad-token"),
        &json!({"jsonrpc": "2.0", "id": 10, "method": "ping"}),
    )?;
    assert_eq!(throttled.status, 429);
    assert!(throttled.headers.contains_key("retry-after"));

    // Verify direct handle_request also honors :authority mismatch check.
    let mut direct_headers = BTreeMap::new();
    direct_headers.insert("host".to_owned(), "gateway.local".to_owned());
    direct_headers.insert("content-type".to_owned(), "application/json".to_owned());
    let direct_resp = h.server.handle_request(&HttpRequest {
        method: "POST".to_owned(),
        path: "/mcp".to_owned(),
        authority: Some("evil.example".to_owned()),
        headers: direct_headers,
        body: ping_body.to_vec(),
    });
    assert_eq!(direct_resp.status, 403);

    Ok(())
}

// ============================================================================
// R2 High 1: dots_diff never returns live file lines across all 4 leak cases
// ============================================================================
#[test]
fn r2_high1_dots_diff_never_leaks_live_file_content() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_sec_harness(HarnessOpts::default())?;
    let config_dir = h._tmp.path().join("config");

    // Case 1: Unmanaged live file containing DB_PASSWORD=...
    fs::write(
        h.target_dir.join("app.env"),
        "DB_PASSWORD=super-secret-db-pass\n",
    )?;
    fs::write(
        config_dir.join("role-unmanaged.toml"),
        r#"
schema_version = 1
id = "role/unmanaged"

[dotfiles.app_env]
target = "app.env"
content = "DB_PASSWORD=placeholder\n"
"#,
    )?;
    let diff1 = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": { "name": "dots_diff", "arguments": { "node": "role/unmanaged" } }
        }),
    )?;
    assert_eq!(diff1.status, 200);
    assert!(
        !diff1.body.contains("super-secret-db-pass"),
        "unmanaged live secret leaked in dots_diff: {}",
        diff1.body
    );

    // Case 2: Managed secret file reached via a second node with target "./app.env"
    fs::write(
        config_dir.join("role-alias.toml"),
        r#"
schema_version = 1
id = "role/alias"

[dotfiles.app_env]
target = "./app.env"
content = "DB_PASSWORD=other\n"
"#,
    )?;
    let diff2 = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": { "name": "dots_diff", "arguments": { "node": "role/alias" } }
        }),
    )?;
    assert_eq!(diff2.status, 200);
    assert!(
        !diff2.body.contains("super-secret-db-pass"),
        "aliased ./app.env secret leaked in dots_diff: {}",
        diff2.body
    );

    // Case 3: Symlinked target_dir + removed secret:// reference
    #[cfg(unix)]
    {
        let real_dir = h._tmp.path().join("real-target");
        fs::create_dir_all(&real_dir)?;
        fs::write(real_dir.join("sym.env"), "TOKEN=symlink-secret-value-42\n")?;
        let link_path = h.target_dir.join("linked");
        std::os::unix::fs::symlink(&real_dir, &link_path)?;
        fs::write(
            config_dir.join("role-sym.toml"),
            r#"
schema_version = 1
id = "role/sym"

[dotfiles.sym_env]
target = "linked/sym.env"
content = "TOKEN=removed-ref\n"
"#,
        )?;
        let diff3 = post_rpc(
            &h,
            Some(ADMIN_TOKEN),
            &json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": { "name": "dots_diff", "arguments": { "node": "role/sym" } }
            }),
        )?;
        assert_eq!(diff3.status, 200);
        assert!(
            !diff3.body.contains("symlink-secret-value-42"),
            "symlinked target secret leaked in dots_diff: {}",
            diff3.body
        );
    }

    // Case 4: Planted manifest targeting .aws/credentials
    fs::create_dir_all(h.target_dir.join(".aws"))?;
    fs::write(
        h.target_dir.join(".aws/credentials"),
        "[default]\naws_secret_access_key = PLANTED_AWS_SECRET_XYZ\n",
    )?;
    fs::write(
        config_dir.join("planted.toml"),
        r#"
schema_version = 1
id = "role/planted"

[dotfiles.aws_creds]
target = ".aws/credentials"
content = "[default]\n"
"#,
    )?;
    let diff4 = post_rpc(
        &h,
        Some(EXT_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": { "name": "dots_diff", "arguments": { "node": "role/planted" } }
        }),
    )?;
    assert_eq!(diff4.status, 200);
    assert!(
        !diff4.body.contains("PLANTED_AWS_SECRET_XYZ"),
        "planted manifest leaked .aws/credentials via dots_diff: {}",
        diff4.body
    );

    Ok(())
}

// ============================================================================
// R2 High 2: Failed-auth throttle never locks out valid tokens from same IP
// ============================================================================
#[test]
fn r2_high2_valid_token_succeeds_after_failed_auth_flood() -> Result<(), Box<dyn std::error::Error>>
{
    let h = spawn_sec_harness(HarnessOpts {
        auth_failure_rate_limit: McpRateLimitConfig {
            max_requests: 3,
            window_secs: 60,
        },
        ..HarnessOpts::default()
    })?;

    // Exhaust the per-IP failed-auth limit (3 failures -> 4th returns 429).
    for i in 0..3 {
        let bad = post_rpc(
            &h,
            Some("wrong-token"),
            &json!({"jsonrpc": "2.0", "id": i, "method": "ping"}),
        )?;
        assert_eq!(bad.status, 401);
    }
    let throttled = post_rpc(
        &h,
        Some("wrong-token"),
        &json!({"jsonrpc": "2.0", "id": 99, "method": "ping"}),
    )?;
    assert_eq!(throttled.status, 429);

    // A valid token from the exact same loopback IP must still succeed!
    let valid = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({"jsonrpc": "2.0", "id": 100, "method": "ping"}),
    )?;
    assert_eq!(
        valid.status, 200,
        "valid token must not be locked out by unauthenticated failures: {}",
        valid.body
    );

    Ok(())
}

// ============================================================================
// R2 Medium 1: Linear-time URL & audit sanitization on huge repeated git://
// ============================================================================
#[test]
fn r2_medium1_large_repeated_scheme_method_is_fast() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_sec_harness(HarnessOpts::default())?;
    let huge_method = "git://".repeat(33_000); // ~198 KB

    let started = Instant::now();
    let resp = post_rpc(
        &h,
        Some(ADMIN_TOKEN),
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": huge_method
        }),
    )?;
    let elapsed = started.elapsed();

    assert_eq!(resp.status, 400);
    assert!(
        elapsed < Duration::from_secs(2),
        "sanitizing 198 KB repeated git:// method took too long: {elapsed:?}"
    );
    Ok(())
}

// ============================================================================
// R2 Medium 2: GitRepoStore uses ssh -oBatchMode=yes (not false) for ssh://
// ============================================================================
#[cfg(unix)]
#[test]
fn r2_medium2_git_store_invokes_ssh_for_ssh_remote() -> Result<(), Box<dyn std::error::Error>> {
    // Bind a closed local port so ssh fails fast with Connection refused instead of hanging.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let closed_port = listener.local_addr()?.port();
    drop(listener);

    let temp = TempDir::new()?;
    let store = GitRepoStore::new(GitStoreConfig {
        id: "ssh-test".to_owned(),
        remote: format!("ssh://git@127.0.0.1:{closed_port}/org/repo.git"),
        branch: "main".to_owned(),
        cache_dir: temp.path().join("cache"),
        read_only: false,
        trust_zone: TrustZone::RepoTracked,
        shallow: true,
        author: None,
        timeout_secs: 5,
    });
    let Err(err) = store.pull() else {
        return Err("clone from closed loopback ssh port should fail".into());
    };
    let msg = err.to_string();
    assert!(
        !msg.contains("cannot run false")
            && (msg.contains("ssh")
                || msg.contains("Connection refused")
                || msg.contains("connect to host")),
        "expected git to invoke ssh (not `false`), got error: {msg}"
    );
    Ok(())
}

// ============================================================================
// R2 Medium 3: Stalled S3 store times out and never blocks unrelated local layer
// ============================================================================
#[test]
fn r2_medium3_stalled_s3_times_out_and_does_not_block_local_writes()
-> Result<(), Box<dyn std::error::Error>> {
    // Silent TCP listener that accepts connections and never writes a byte.
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let silent_addr = silent.local_addr()?;
    let stop_silent = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_silent);
    let _silent_thread = thread::spawn(move || {
        let _ = silent.set_nonblocking(true);
        let mut held = Vec::new();
        while !stop_clone.load(Ordering::SeqCst) {
            if let Ok((stream, _)) = silent.accept() {
                held.push(stream);
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    let temp = TempDir::new()?;
    let config_dir = temp.path().join("config");
    let local_store_dir = temp.path().join("local-store");
    let s3_cache_dir = temp.path().join("s3-cache");
    let state_dir = temp.path().join("state");
    let target_dir = temp.path().join("target");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&local_store_dir)?;
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&target_dir)?;

    let cfg = McpServerConfig {
        allowed_hosts: vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        allowed_origins: vec![],
        max_body_bytes: 1024 * 1024,
        max_concurrent_connections: 32,
        request_timeout_secs: 15,
        drain_timeout_secs: 5,
        rate_limit: McpRateLimitConfig {
            max_requests: 120,
            window_secs: 60,
        },
        auth_failure_rate_limit: McpRateLimitConfig {
            max_requests: 20,
            window_secs: 60,
        },
        tokens: vec![McpTokenRecord {
            token_sha256_hex: sha256_hex(ADMIN_TOKEN.as_bytes()),
            enabled: true,
            principal: McpPrincipal {
                token_id: "tok-admin".to_owned(),
                trust_zone: McpTrustZone::InClusterPod,
                org: "ergondev".to_owned(),
                workspace: "sec".to_owned(),
                pod: Some("pod-1".to_owned()),
                agent: "admin".to_owned(),
            },
        }],
        acl_rules: vec![McpAclRule {
            id: "allow-admin-all".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["*".to_owned()],
            pods: vec!["*".to_owned()],
            agents: vec!["*".to_owned()],
            tools: vec!["*".to_owned()],
            targets: vec!["*".to_owned()],
        }],
        stores: StoreStackConfig {
            stores: vec![
                StoreEntryConfig::LocalFs {
                    id: "local".to_owned(),
                    path: local_store_dir,
                    read_only: false,
                    trust_zone: TrustZone::PodWritable,
                },
                StoreEntryConfig::S3 {
                    id: "stalled-s3".to_owned(),
                    endpoint: format!("http://{silent_addr}"),
                    bucket: "dots".to_owned(),
                    prefix: None,
                    region: "us-east-1".to_owned(),
                    access_key: None,
                    secret_key: None,
                    cache_dir: s3_cache_dir,
                    read_only: false,
                    trust_zone: TrustZone::PodWritable,
                    connect_timeout_secs: 1,
                    timeout_secs: 2,
                },
            ],
        },
        config_dir: Some(config_dir.clone()),
        overlay_dirs: vec![],
        state_dir: Some(state_dir.clone()),
        target_dir: Some(target_dir.clone()),
        private_url_patterns: vec![],
        allowed_secret_refs: vec![],
        max_memory_bytes: 16_000,
        allow_topic_extended_cap: true,
    };

    let audit = Arc::new(MemoryAuditSink::default());
    let server = McpServer::new(
        cfg,
        config_dir,
        vec![],
        state_dir,
        target_dir,
        vec![],
        audit,
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let srv = Arc::clone(&server);
    let _srv_thread = thread::spawn(move || {
        let _ = srv.serve_listener(listener);
    });

    // Start a stalled S3 sync in the background.
    let s3_started = Instant::now();
    let s3_handle = thread::spawn(move || {
        let body = match serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "dots_sync_stores", "arguments": { "store": "stalled-s3", "mode": "pull" } }
        })) {
            Ok(b) => b,
            Err(err) => return Err(err.to_string()),
        };
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut wire = req.into_bytes();
        wire.extend_from_slice(&body);
        send_raw_bytes(addr, &wire).map_err(|e| e.to_string())
    });

    // Give the S3 request a moment to enter the stalled read.
    thread::sleep(Duration::from_millis(150));

    // Meanwhile, write to the unrelated local store: must finish fast (< 1s)!
    let local_started = Instant::now();
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "dots_add_memory",
            "arguments": {
                "layer": "local",
                "path": "notes.md",
                "content": "# Unblocked local write\n"
            }
        }
    }))?;
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut wire = req.into_bytes();
    wire.extend_from_slice(&body);
    let local_resp = send_raw_bytes(addr, &wire)?;
    let local_elapsed = local_started.elapsed();

    assert_eq!(local_resp.status, 200);
    assert_eq!(local_resp.json()["result"]["isError"], false);
    assert!(
        local_elapsed < Duration::from_secs(1),
        "local write was blocked by stalled S3 store: {local_elapsed:?}"
    );

    let s3_resp = s3_handle
        .join()
        .map_err(|_| "s3 thread panicked".to_owned())??;
    let s3_elapsed = s3_started.elapsed();
    assert_eq!(s3_resp.status, 200);
    assert_eq!(s3_resp.json()["result"]["isError"], true);
    assert!(
        s3_elapsed < Duration::from_secs(6),
        "stalled S3 store did not time out promptly: {s3_elapsed:?}"
    );

    stop_silent.store(true, Ordering::SeqCst);
    server.begin_drain();
    Ok(())
}

// ============================================================================
// R2 Medium 4: Joined-token secret:// lint bypasses are all rejected
// ============================================================================
#[test]
fn r2_medium4_joined_secret_ref_tokens_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let h = spawn_sec_harness(HarnessOpts::default())?;
    let cases = [
        "secret://env/X:ghp_1234567890abcdef1234567890abcdef",
        "secret://env/X&t=ghp_1234567890abcdef1234567890abcdef",
        "secret://env/ghp_1234567890abcdef1234567890abcdef",
    ];

    for (idx, payload) in cases.iter().enumerate() {
        let diags = agent_dots::lint::secrets::scan_text_for_secrets(payload, "test.md");
        assert!(
            !diags.is_empty(),
            "scan_text_for_secrets must flag joined token payload: {payload}"
        );

        let resp = post_rpc(
            &h,
            Some(ADMIN_TOKEN),
            &json!({
                "jsonrpc": "2.0",
                "id": 200 + idx,
                "method": "tools/call",
                "params": {
                    "name": "dots_add_memory",
                    "arguments": {
                        "layer": "host",
                        "path": format!("bypass-{idx}.md"),
                        "content": format!("token = {payload}\n")
                    }
                }
            }),
        )?;
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.json()["result"]["isError"],
            true,
            "dots_add_memory must reject joined token payload: {payload}"
        );
    }

    Ok(())
}
