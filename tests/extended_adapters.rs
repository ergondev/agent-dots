//! Adapter contract tests for OpenCode, Antigravity, Kimi, Grok, ZCode, Pi, and Crush adapters.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use agent_dots::adapter::{
    AdapterError, AdapterRegistry, AntigravityAdapter, CrushAdapter, FileFormat, GrokAdapter,
    HarnessAdapter, KimiAdapter, OpenCodeAdapter, PiAdapter, ZCodeAdapter,
};
use agent_dots::engine::EvalContext;
use agent_dots::frontend::{EnvValue, SecretRef, TrustZone};
use agent_dots::ir::{
    HookSpec, InstructionSection, LintPolicy, McpServerSpec, PermissionSet, ProvenanceLog,
    ResolvedConfig,
};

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
        package_hooks: Vec::new(),
        mcp_servers,
        dotfiles: BTreeMap::new(),
        lint_policy,
        provenance: ProvenanceLog::default(),
    }
}

#[test]
fn registry_has_all_ten_default_adapters() {
    let registry = AdapterRegistry::with_defaults();
    let names = registry.names();
    assert_eq!(names.len(), 10);
    assert_eq!(
        names,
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
}

#[test]
fn opencode_projects_copy_only_with_mcp_and_plugins() {
    let adapter = OpenCodeAdapter::new();
    let ir = sample_ir();
    let mut existing = BTreeMap::new();
    existing.insert(
        PathBuf::from("opencode.json"),
        br#"{"theme":"nord","userKey":42}"#.to_vec(),
    );

    let planned = adapter.project(&ir, &existing).expect("opencode project");
    assert_eq!(planned.len(), 2);
    assert_eq!(planned[0].path, PathBuf::from("AGENTS.md"));
    assert_eq!(planned[0].format, FileFormat::Markdown);
    assert!(!planned[0].allow_symlink);

    let config = &planned[1];
    assert_eq!(config.path, PathBuf::from("opencode.json"));
    assert_eq!(config.format, FileFormat::Json);
    assert!(!config.allow_symlink);
    assert!(!config.warnings.is_empty());

    let parsed: serde_json::Value = serde_json::from_slice(&config.content).expect("valid json");
    assert_eq!(parsed["theme"], "nord");
    assert_eq!(parsed["userKey"], 42);
    assert_eq!(parsed["mcp"]["momento"]["command"], "momento-mcp");
    assert_eq!(
        parsed["mcp"]["momento"]["env"]["MOMENTO_TOKEN"],
        "secret://cloudwarden/momento_ro_token"
    );
    assert_eq!(parsed["plugin"], serde_json::json!(["rust-analyzer"]));
    assert_eq!(
        parsed["permissions"]["deny"],
        serde_json::json!(["Bash(rm -rf *)", "Bash(cargo publish)"])
    );
}

#[test]
fn antigravity_projects_and_enforces_23500_byte_ceiling() {
    let adapter = AntigravityAdapter::new();
    let ir = sample_ir();
    let mut existing = BTreeMap::new();
    existing.insert(
        PathBuf::from(".antigravity/mcp_config.json"),
        br#"{"unmanaged":true}"#.to_vec(),
    );

    let planned = adapter
        .project(&ir, &existing)
        .expect("antigravity project");
    assert_eq!(planned.len(), 2);
    assert_eq!(planned[0].path, PathBuf::from(".antigravity/rules.md"));
    assert_eq!(
        planned[1].path,
        PathBuf::from(".antigravity/mcp_config.json")
    );

    let parsed: serde_json::Value =
        serde_json::from_slice(&planned[1].content).expect("valid json");
    assert_eq!(parsed["unmanaged"], true);
    assert_eq!(parsed["mcpServers"]["momento"]["command"], "momento-mcp");

    let mut huge_ir = sample_ir();
    huge_ir.instructions[0].content = "a".repeat(23_501);
    let err = adapter
        .project(&huge_ir, &BTreeMap::new())
        .expect_err("must reject > 23500 bytes");
    match err {
        AdapterError::MemoryCapExceeded {
            harness, max_bytes, ..
        } => {
            assert_eq!(harness, "antigravity");
            assert_eq!(max_bytes, 23_500);
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn kimi_projects_toml_and_preserves_unmanaged_tables() {
    let adapter = KimiAdapter::new();
    let ir = sample_ir();
    let mut existing = BTreeMap::new();
    existing.insert(
        PathBuf::from(".kimi/config.toml"),
        b"[user]\nname = \"thomas\"\n".to_vec(),
    );

    let planned = adapter.project(&ir, &existing).expect("kimi project");
    assert_eq!(planned.len(), 2);
    assert_eq!(planned[0].path, PathBuf::from("AGENTS.md"));
    assert_eq!(planned[1].path, PathBuf::from(".kimi/config.toml"));
    assert_eq!(planned[1].format, FileFormat::Toml);

    let text = String::from_utf8(planned[1].content.clone()).expect("utf8");
    let parsed: toml::Value = toml::from_str(&text).expect("valid toml");
    assert_eq!(parsed["user"]["name"].as_str(), Some("thomas"));
    assert_eq!(
        parsed["mcp_servers"]["momento"]["command"].as_str(),
        Some("momento-mcp")
    );
    assert_eq!(
        parsed["mcp_servers"]["momento"]["env"]["MOMENTO_TOKEN"].as_str(),
        Some("secret://cloudwarden/momento_ro_token")
    );
    assert!(!planned[1].warnings.is_empty());
}

#[test]
fn json_extended_adapters_surgical_merge_and_determinism() {
    let ir = sample_ir();
    let adapters: Vec<(&dyn HarnessAdapter, &str, &str)> = vec![
        (&GrokAdapter, ".grok/GROK.md", ".grok/settings.json"),
        (
            &ZCodeAdapter,
            ".zcode/instructions.md",
            ".zcode/config.json",
        ),
        (&PiAdapter, ".pi/AGENTS.md", ".pi/settings.json"),
        (&CrushAdapter, "CRUSH.md", ".crush.json"),
    ];

    for (adapter, md_path, json_path) in adapters {
        let mut existing = BTreeMap::new();
        existing.insert(
            PathBuf::from(json_path),
            br#"{"keepMe":"yes","nested":{"a":1}}"#.to_vec(),
        );

        let first = adapter.project(&ir, &existing).expect("first project");
        let second = adapter.project(&ir, &existing).expect("second project");
        assert_eq!(
            first,
            second,
            "adapter {} must be deterministic",
            adapter.name()
        );

        assert_eq!(first.len(), 2);
        assert_eq!(first[0].path, PathBuf::from(md_path));
        assert_eq!(first[0].format, FileFormat::Markdown);
        assert_eq!(first[1].path, PathBuf::from(json_path));
        assert_eq!(first[1].format, FileFormat::Json);
        assert!(!first[1].warnings.is_empty());

        let parsed: serde_json::Value =
            serde_json::from_slice(&first[1].content).expect("valid json");
        assert_eq!(parsed["keepMe"], "yes");
        assert_eq!(parsed["nested"]["a"], 1);
        assert_eq!(parsed["mcpServers"]["momento"]["command"], "momento-mcp");
        assert_eq!(
            parsed["mcpServers"]["momento"]["env"]["MOMENTO_TOKEN"],
            "secret://cloudwarden/momento_ro_token"
        );
    }
}
