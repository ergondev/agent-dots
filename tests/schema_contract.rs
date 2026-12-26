use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use agent_dots::frontend::parse_raw_node;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let entries = fs::read_dir(dir).unwrap_or_else(|err| {
        panic!("failed to read fixture directory {}: {err}", dir.display());
    });
    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("failed to read dir entry: {err}"));
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    files
}

#[test]
fn schema_is_well_formed_draft_2020_12() {
    let schema_path = repo_root().join("schemas/agent-dots-v1.schema.json");
    let raw = fs::read_to_string(&schema_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", schema_path.display()));
    let schema: Value =
        serde_json::from_str(&raw).unwrap_or_else(|err| panic!("schema is not valid JSON: {err}"));

    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert!(
        schema.get("$id").and_then(Value::as_str).is_some(),
        "schema must declare $id"
    );
    assert_eq!(
        schema.get("$ref").and_then(Value::as_str),
        Some("#/$defs/RawNode")
    );

    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("schema must contain $defs object"));
    assert!(defs.contains_key("TrustZone"), "missing $defs.TrustZone");
    assert!(defs.contains_key("RawNode"), "missing $defs.RawNode");

    let node_props = defs["RawNode"]
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("RawNode must define properties"));
    for required_prop in [
        "schema_version",
        "id",
        "extends",
        "selectors",
        "meta",
        "settings",
        "permissions",
        "mcp_servers",
        "hooks",
        "instructions",
        "dotfiles",
        "plugins",
        "plugin_bundles",
        "skills",
        "package_hooks",
        "overlays",
    ] {
        assert!(
            node_props.contains_key(required_prop),
            "RawNode schema missing property '{required_prop}'"
        );
    }

    let meta_props = defs["RawMeta"]
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("RawMeta must define properties"));
    assert!(
        meta_props.contains_key("trust_zone"),
        "RawMeta schema missing property 'trust_zone'"
    );
}

#[test]
fn valid_fixtures_parse_with_parse_raw_node() {
    let valid_dir = repo_root().join("schemas/fixtures/agent-dots-v1/valid");
    let files = collect_json_files(&valid_dir);
    assert!(
        !files.is_empty(),
        "expected at least one valid fixture in {}",
        valid_dir.display()
    );

    for path in files {
        let input = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        let node = parse_raw_node(&path, &input).unwrap_or_else(|err| {
            panic!("valid fixture {} failed to parse: {err}", path.display())
        });
        assert_eq!(node.schema_version, 1, "fixture {}", path.display());
        assert!(!node.id.trim().is_empty(), "fixture {}", path.display());
    }
}

#[test]
fn invalid_fixtures_are_rejected_by_parse_raw_node() {
    let invalid_dir = repo_root().join("schemas/fixtures/agent-dots-v1/invalid");
    let files = collect_json_files(&invalid_dir);
    assert!(
        files.len() >= 5,
        "expected at least five invalid fixtures in {}, found {}",
        invalid_dir.display(),
        files.len()
    );

    for path in files {
        let input = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        assert!(
            parse_raw_node(&path, &input).is_err(),
            "invalid fixture {} unexpectedly parsed",
            path.display()
        );
    }
}

#[test]
fn proto_contract_declares_service_and_rpcs() {
    let proto_path = repo_root().join("proto/agent_dots/v1/agent_dots.proto");
    let content = fs::read_to_string(&proto_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", proto_path.display()));

    assert!(content.contains("syntax = \"proto3\";"));
    assert!(content.contains("package agent_dots.v1;"));
    assert!(content.contains("service AgentDotsService"));
    assert!(content.contains("message CallerContext"));
    assert!(content.contains("message LintDiagnostic"));
    assert!(content.contains("message DriftEntry"));

    for rpc in [
        "rpc Explain(",
        "rpc Diff(",
        "rpc Apply(",
        "rpc Rollback(",
        "rpc Export(",
        "rpc ListLayers(",
        "rpc AddMemory(",
        "rpc UpdateRule(",
        "rpc SyncStores(",
    ] {
        assert!(content.contains(rpc), "proto missing '{rpc}'");
    }

    let opens = content.matches('{').count();
    let closes = content.matches('}').count();
    assert_eq!(opens, closes, "proto has unbalanced braces");
}
