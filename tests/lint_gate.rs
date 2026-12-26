//! Integration tests for the built-in lint gate (mo-6f0z0a).

use std::collections::BTreeMap;

use agent_dots::engine::EvalContext;
use agent_dots::error::{Error, exit_code};
use agent_dots::frontend::{EnvValue, ScalarValue, SecretRef, TrustZone};
use agent_dots::ir::{
    InstructionSection, LintPolicy, McpServerSpec, PermissionSet, ProvenanceLog, ResolvedConfig,
};
use agent_dots::lint::budget::{DEFAULT_CORE_MEMORY_CAP_BYTES, GEMINI_HARD_CEILING_BYTES};
use agent_dots::lint::{LintRunner, LintSeverity};

fn base_config() -> ResolvedConfig {
    ResolvedConfig {
        target_node: "role/test".to_owned(),
        eval_context: EvalContext::default(),
        trust_zone: TrustZone::RepoTracked,
        settings: BTreeMap::new(),
        instructions: Vec::new(),
        permissions: PermissionSet::default(),
        plugins: Vec::new(),
        plugin_bundles: BTreeMap::new(),
        skills: BTreeMap::new(),
        hooks: BTreeMap::new(),
        mcp_servers: BTreeMap::new(),
        dotfiles: BTreeMap::new(),
        package_hooks: Vec::new(),
        lint_policy: LintPolicy::default(),
        provenance: ProvenanceLog::default(),
    }
}

#[test]
fn clean_config_passes_lint_gate() {
    let mut cfg = base_config();
    cfg.permissions.allow.push("Bash(cargo test *)".to_owned());
    cfg.permissions.deny.push("Bash(rm -rf *)".to_owned());
    cfg.instructions.push(InstructionSection {
        id: "core".to_owned(),
        heading: Some("# Core Rules".to_owned()),
        content: "See [Rust docs](https://doc.rust-lang.org).".to_owned(),
    });

    let report = LintRunner::new().enforce(&cfg);
    assert!(report.is_ok(), "expected clean config to pass: {report:?}");
}

#[test]
fn default_16kb_memory_cap_rejects_overflow_with_exit_code_5() {
    let mut cfg = base_config();
    cfg.instructions.push(InstructionSection {
        id: "large".to_owned(),
        heading: None,
        content: "a".repeat(DEFAULT_CORE_MEMORY_CAP_BYTES + 1),
    });

    let err = match LintRunner::new().enforce(&cfg) {
        Ok(report) => panic!("expected lint failure, got ok: {report:?}"),
        Err(err) => err,
    };

    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);
    assert!(matches!(err, Error::LintFailure(_)));
    assert!(err.to_string().contains("budget/max-memory-bytes"));
}

#[test]
fn gemini_23_5kb_hard_ceiling_rejects_overflow() {
    let mut cfg = base_config();
    cfg.eval_context.harness = Some("gemini".to_owned());
    cfg.lint_policy.max_memory_bytes = Some(30_000);
    cfg.instructions.push(InstructionSection {
        id: "gemini-large".to_owned(),
        heading: None,
        content: "b".repeat(GEMINI_HARD_CEILING_BYTES + 1),
    });

    let report = LintRunner::new().run(&cfg);
    assert!(report.has_errors());
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "budget/gemini-hard-ceiling" && d.severity == LintSeverity::Error)
    );
}

#[test]
fn unsafe_bash_wildcards_and_broad_globs_are_rejected() {
    let mut cfg = base_config();
    cfg.permissions.allow = vec![
        "Bash(git *)".to_owned(),
        "Bash(rm *)".to_owned(),
        "Read(/**)".to_owned(),
        "Bash(cargo test *)".to_owned(),
    ];

    let report = LintRunner::new().run(&cfg);
    assert_eq!(report.error_count(), 3);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "permissions/bash-wildcard")
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "permissions/broad-path-glob")
    );
}

#[test]
fn markdown_link_integrity_checks_files_and_anchors() {
    let dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => panic!("failed to create tempdir: {e}"),
    };
    let doc_path = dir.path().join("guide.md");
    if let Err(e) = std::fs::write(&doc_path, "# Getting Started\n\nHello.\n") {
        panic!("failed to write guide.md: {e}");
    }

    let mut cfg = base_config();
    cfg.instructions.push(InstructionSection {
        id: "links".to_owned(),
        heading: Some("# Index".to_owned()),
        content: [
            "Valid file: [guide](guide.md#getting-started)",
            "Missing file: [missing](nope.md)",
            "Missing anchor: [bad](guide.md#nonexistent)",
            "Valid local: [self](#index)",
            "External: [web](https://example.com)",
        ]
        .join("\n"),
    });

    let report = LintRunner::new().with_base_dir(dir.path()).run(&cfg);
    assert_eq!(report.error_count(), 2);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "links/broken-file")
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "links/broken-anchor")
    );
}

#[test]
fn literal_secret_is_rejected_while_opaque_secret_ref_is_allowed() {
    let mut cfg = base_config();
    let mut env = BTreeMap::new();
    env.insert(
        "SAFE_TOKEN".to_owned(),
        EnvValue::Secret(SecretRef {
            store: "cloudwarden".to_owned(),
            key: "momento_ro_token".to_owned(),
        }),
    );
    env.insert(
        "SAFE_URI".to_owned(),
        EnvValue::Literal("secret://cloudwarden/other_token".to_owned()),
    );
    env.insert(
        "LEAKED_GH".to_owned(),
        EnvValue::Literal("ghp_1234567890abcdef".to_owned()),
    );
    cfg.mcp_servers.insert(
        "demo".to_owned(),
        McpServerSpec {
            command: "demo-mcp".to_owned(),
            args: Vec::new(),
            env,
            project_as_env: false,
        },
    );
    cfg.settings.insert(
        "private_key".to_owned(),
        ScalarValue::String(
            "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----".to_owned(),
        ),
    );

    let err = match LintRunner::new().enforce(&cfg) {
        Ok(report) => panic!("expected secret leak failure, got ok: {report:?}"),
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);
    let msg = err.to_string();
    assert!(msg.contains("secrets/literal-token"));
    assert!(msg.contains("secrets/private-key"));
    assert!(!msg.contains("SAFE_TOKEN"));
    assert!(!msg.contains("SAFE_URI"));
}

#[test]
fn private_url_pattern_is_rejected_on_public_tagged_nodes() {
    let mut cfg = base_config();
    cfg.settings.insert(
        "visibility".to_owned(),
        ScalarValue::String("public".to_owned()),
    );
    cfg.instructions.push(InstructionSection {
        id: "urls".to_owned(),
        heading: None,
        content: "Internal host: https://artifacts.internal.example/build".to_owned(),
    });

    let runner = LintRunner::new()
        .with_disallowed_private_urls(vec!["artifacts.internal.example".to_owned()]);
    let report = runner.run(&cfg);
    assert_eq!(report.error_count(), 1);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "secrets/private-url")
    );
}
