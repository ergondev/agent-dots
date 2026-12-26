//! Adapter contract tests for Claude, Codex, and Gemini harness adapters.

use std::collections::BTreeMap;
use std::path::PathBuf;

use agent_dots::adapter::{
    AdapterError, AdapterRegistry, ClaudeAdapter, CodexAdapter, FileFormat, GeminiAdapter,
    HarnessAdapter,
};
use agent_dots::engine::EvalContext;
use agent_dots::frontend::{EnvValue, SecretRef, TrustZone};
use agent_dots::ir::{
    HookSpec, InstructionSection, LintPolicy, McpServerSpec, PermissionSet, ProvenanceLog,
    ResolvedConfig,
};
use agent_dots::sha256_hex;

fn sample_ir() -> ResolvedConfig {
    let mut hooks = BTreeMap::new();
    hooks.insert(
        "guard-bash".to_string(),
        HookSpec {
            event: "PreToolUse".to_string(),
            matcher: Some("Bash".to_string()),
            command: "agent-guard".to_string(),
            action: Some("ask".to_string()),
        },
    );
    hooks.insert(
        "cleanup".to_string(),
        HookSpec {
            event: "SessionEnd".to_string(),
            matcher: None,
            command: "cleanup.sh".to_string(),
            action: None,
        },
    );

    let mut mcp_env = BTreeMap::new();
    mcp_env.insert(
        "MOMENTO_TOKEN".to_string(),
        EnvValue::Secret(SecretRef {
            store: "cloudwarden".to_string(),
            key: "momento_ro_token".to_string(),
        }),
    );

    let mut mcp_servers = BTreeMap::new();
    mcp_servers.insert(
        "momento".to_string(),
        McpServerSpec {
            command: "momento-mcp".to_string(),
            args: vec!["--readonly".to_string()],
            env: mcp_env,
            project_as_env: false,
        },
    );

    let mut lint_policy = LintPolicy::default();
    lint_policy.retired_plugins.insert("ponytail".to_string());

    ResolvedConfig {
        target_node: "role/task-worker".to_string(),
        eval_context: EvalContext::default(),
        trust_zone: TrustZone::PodWritable,
        settings: BTreeMap::new(),
        instructions: vec![InstructionSection {
            id: "core".to_string(),
            heading: Some("Core Rules".to_string()),
            content: "Keep responses concise.".to_string(),
        }],
        permissions: PermissionSet {
            allow: vec!["Read".to_string(), "Grep".to_string()],
            deny: vec!["Bash(rm -rf *)".to_string()],
            ask: vec!["Bash(cargo publish)".to_string()],
        },
        plugins: vec!["rust-analyzer".to_string(), "ponytail".to_string()],
        plugin_bundles: BTreeMap::new(),
        skills: BTreeMap::new(),
        hooks,
        mcp_servers,
        dotfiles: BTreeMap::new(),
        package_hooks: Vec::new(),
        lint_policy,
        provenance: ProvenanceLog::default(),
    }
}

#[test]
fn registry_contains_all_default_adapters() {
    let registry = AdapterRegistry::with_defaults();
    assert_eq!(
        registry.names(),
        vec![
            "antigravity",
            "claude",
            "codex",
            "crush",
            "gemini",
            "grok",
            "kimi",
            "opencode",
            "pi",
            "zcode",
        ]
    );
    assert!(registry.get("claude").is_some());
    assert!(registry.get("codex").is_some());
    assert!(registry.get("gemini").is_some());
    assert!(registry.get("unknown").is_none());
}

#[test]
fn claude_fresh_projection_and_surgical_merge() -> Result<(), Box<dyn std::error::Error>> {
    let adapter = ClaudeAdapter::new();
    assert!(adapter.capabilities().supports_ask);
    assert!(!adapter.capabilities().supports_symlink);
    assert_eq!(adapter.capabilities().max_memory_bytes, Some(16_000));

    let ir = sample_ir();
    let mut existing = BTreeMap::new();
    existing.insert(
        PathBuf::from(".claude/settings.json"),
        br#"{"userTheme":"solarized","runtimeCache":{"hits":42}}"#.to_vec(),
    );

    let planned = adapter.project(&ir, &existing)?;
    assert_eq!(planned.len(), 2);

    let md = &planned[0];
    assert_eq!(md.path, PathBuf::from("CLAUDE.md"));
    assert_eq!(md.format, FileFormat::Markdown);
    assert!(!md.allow_symlink);
    assert!(String::from_utf8_lossy(&md.content).contains("## Core Rules"));

    let settings = &planned[1];
    assert_eq!(settings.path, PathBuf::from(".claude/settings.json"));
    assert_eq!(settings.format, FileFormat::Json);
    assert!(!settings.allow_symlink);

    let parsed: serde_json::Value = serde_json::from_slice(&settings.content)?;
    // Unmanaged keys preserved.
    assert_eq!(parsed["userTheme"], "solarized");
    assert_eq!(parsed["runtimeCache"]["hits"], 42);
    // Managed permissions mapped.
    assert_eq!(
        parsed["permissions"]["allow"],
        serde_json::json!(["Read", "Grep"])
    );
    assert_eq!(
        parsed["permissions"]["ask"],
        serde_json::json!(["Bash(cargo publish)"])
    );
    assert_eq!(
        parsed["permissions"]["deny"],
        serde_json::json!(["Bash(rm -rf *)"])
    );
    // Retired plugin pruned.
    assert_eq!(parsed["enabledPlugins"]["rust-analyzer"], true);
    assert!(parsed["enabledPlugins"].get("ponytail").is_none());
    // Secret remains opaque.
    assert_eq!(
        parsed["mcpServers"]["momento"]["env"]["MOMENTO_TOKEN"],
        "secret://cloudwarden/momento_ro_token"
    );

    Ok(())
}

#[test]
fn codex_ask_downgrade_toml_merge_and_trusted_hash() -> Result<(), Box<dyn std::error::Error>> {
    let adapter = CodexAdapter::new();
    assert!(!adapter.capabilities().supports_ask);
    assert!(adapter.capabilities().supports_symlink);

    let ir = sample_ir();
    let mut existing = BTreeMap::new();
    existing.insert(
        PathBuf::from("config.toml"),
        br#"model = "gpt-6.2-sol"

[user_custom]
keep_me = true
"#
        .to_vec(),
    );

    let planned = adapter.project(&ir, &existing)?;
    assert_eq!(planned.len(), 3);

    let hooks = planned
        .iter()
        .find(|p| p.path == *"hooks.json")
        .ok_or("missing hooks.json")?;
    assert!(
        hooks
            .warnings
            .iter()
            .any(|w| w.contains("downgraded hook 'guard-bash' to `deny`"))
    );
    assert!(
        hooks
            .warnings
            .iter()
            .any(|w| w.contains("omitted hook 'cleanup'"))
    );
    let hooks_json: serde_json::Value = serde_json::from_slice(&hooks.content)?;
    assert_eq!(hooks_json["PreToolUse"][0]["action"], "deny");
    assert!(hooks_json.get("SessionEnd").is_none());

    let cfg = planned
        .iter()
        .find(|p| p.path == *"config.toml")
        .ok_or("missing config.toml")?;
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("downgraded permission rule 'Bash(cargo publish)' to `deny`"))
    );
    let cfg_text = String::from_utf8(cfg.content.clone())?;
    let cfg_toml: toml::Value = toml::from_str(&cfg_text)?;
    // Unmanaged keys and tables preserved.
    assert_eq!(cfg_toml["model"].as_str(), Some("gpt-6.2-sol"));
    assert_eq!(cfg_toml["user_custom"]["keep_me"].as_bool(), Some(true));
    // Ask permission downgraded to deny.
    let deny_list = cfg_toml["permissions"]["deny"]
        .as_array()
        .ok_or("missing permissions.deny")?;
    assert!(
        deny_list
            .iter()
            .any(|v| v.as_str() == Some("Bash(cargo publish)"))
    );
    // Trusted hash matches hooks.json SHA-256.
    let expected_hash = sha256_hex(&hooks.content);
    assert_eq!(
        cfg_toml["projects"]["role/task-worker"]["trust_level"].as_str(),
        Some("trusted")
    );
    assert_eq!(
        cfg_toml["projects"]["role/task-worker"]["hooks_sha256"].as_str(),
        Some(expected_hash.as_str())
    );

    Ok(())
}

#[test]
fn gemini_translates_pre_tool_use_and_enforces_23500_cap() -> Result<(), Box<dyn std::error::Error>>
{
    let adapter = GeminiAdapter::new();
    assert_eq!(adapter.capabilities().max_memory_bytes, Some(23_500));

    let ir = sample_ir();
    let mut existing = BTreeMap::new();
    existing.insert(
        PathBuf::from(".gemini/settings.json"),
        br#"{"ui":{"compact":true}}"#.to_vec(),
    );

    let planned = adapter.project(&ir, &existing)?;
    assert_eq!(planned.len(), 2);

    let settings = &planned[1];
    let parsed: serde_json::Value = serde_json::from_slice(&settings.content)?;
    assert_eq!(parsed["ui"]["compact"], true);
    assert!(parsed["hooks"].get("BeforeTool").is_some());
    assert!(parsed["hooks"].get("PreToolUse").is_none());

    // Overflowing 23,500 bytes fails loudly.
    let mut oversized = sample_ir();
    oversized.instructions = vec![InstructionSection {
        id: "huge".to_string(),
        heading: None,
        content: "x".repeat(23_501),
    }];
    let err = adapter.project(&oversized, &BTreeMap::new());
    assert!(matches!(
        err,
        Err(AdapterError::MemoryCapExceeded {
            harness: "gemini",
            max_bytes: 23_500,
            ..
        })
    ));

    Ok(())
}

#[test]
fn adapters_are_deterministic_across_repeated_runs() -> Result<(), Box<dyn std::error::Error>> {
    let ir = sample_ir();
    let existing = BTreeMap::new();
    let registry = AdapterRegistry::with_defaults();

    for name in registry.names() {
        let adapter = registry.get(name).ok_or("adapter missing")?;
        let first = adapter.project(&ir, &existing)?;
        let second = adapter.project(&ir, &existing)?;
        assert_eq!(
            first, second,
            "adapter '{name}' output was not deterministic"
        );
    }

    Ok(())
}
