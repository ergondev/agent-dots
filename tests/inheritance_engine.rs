use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use agent_dots::engine::{EvalContext, ResolutionError, Resolver};
use agent_dots::frontend::{Priority, ScalarValue, TrustZone};
use agent_dots::init::{ManifestFormat, scaffold};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_agent-dots");

fn write_node(root: &Path, rel_path: &str, contents: &str) -> TestResult {
    let full = root.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&full, contents)?;
    Ok(())
}

#[test]
fn five_tier_mixed_format_inheritance_resolves_deterministically() -> TestResult {
    let dir = TempDir::new()?;

    // Tier 1: base (TOML)
    write_node(
        dir.path(),
        "nodes/base/default.toml",
        r#"schema_version = 1
id = "base/default"

[meta]
trust_zone = "repo-tracked"

[settings.max_context_bytes]
value = 16000
priority = "default"

[settings.default_shell]
value = "/bin/bash"
priority = "default"

[settings.locked_policy]
value = "strict"
priority = "force"

[permissions.allow]
op = "append"
priority = "default"
items = ["Read", "Grep"]

[permissions.deny]
op = "prepend"
priority = "force"
items = ["Bash(rm -rf *)"]

[plugins]
op = "append"
priority = "default"
items = ["base-lint", "ponytail", "legacy-plugin"]

[mcp_servers.legacy_jira]
command = "jira-mcp"
priority = "default"

[[instructions]]
id = "core"
heading = "Core"
content = "Base rule."
priority = "default"
"#,
    )?;

    // Tier 2: org (YAML)
    write_node(
        dir.path(),
        "nodes/org/ergon.yaml",
        r#"schema_version: 1
id: org/ergon
extends:
  - base/default

settings:
  default_shell:
    value: /bin/zsh
    priority: normal
  locked_policy:
    value: relaxed
    priority: normal

permissions:
  allow:
    op: append
    priority: normal
    items:
      - Glob
      - Read

plugins:
  op: remove
  priority: normal
  items:
    - ponytail

mcp_servers:
  momento:
    command: momento-mcp
    args: ["--readonly"]
    priority: normal
    env:
      MOMENTO_TOKEN: "secret://cloudwarden/momento_ro_token"
"#,
    )?;

    // Tier 3: project (JSON)
    write_node(
        dir.path(),
        "nodes/project/agent-dots.json",
        r#"{
  "schema_version": 1,
  "id": "project/agent-dots",
  "extends": ["org/ergon"],
  "permissions": {
    "allow": {
      "op": "append",
      "priority": "normal",
      "items": ["Bash(cargo test *)"]
    }
  },
  "mcp_servers": {
    "legacy_jira": {
      "tombstone": true,
      "priority": "normal",
      "reason": "Retired in favour of Momento"
    }
  },
  "instructions": [
    {
      "id": "project",
      "heading": "Project",
      "content": "Run cargo clippy.",
      "priority": "normal"
    }
  ]
}
"#,
    )?;

    // Tier 4: role (TOML)
    write_node(
        dir.path(),
        "nodes/role/task-worker.toml",
        r#"schema_version = 1
id = "role/task-worker"
extends = ["project/agent-dots"]

[selectors]
role = ["task-worker"]
os = ["linux", "macos"]
env = ["host", "pod"]

[meta]
trust_zone = "pod-writable"

[plugins]
op = "prepend"
priority = "normal"
items = ["rust-analyzer", "ponytail"]
"#,
    )?;

    // Tier 5: harness/model (YAML)
    write_node(
        dir.path(),
        "nodes/harness/gemini-helium.yaml",
        r#"schema_version: 1
id: harness/gemini-helium
extends:
  - role/task-worker

overlays:
  - when:
      harness: [gemini]
      model: [gemini-helium]
      tags: [cluster]
    settings:
      max_memory_bytes:
        value: 23500
        priority: force
  - when:
      os: [macos]
      env: [host]
    dotfiles:
      zshrc_extras:
        target: ~/.zshrc.local
        mode: "0644"
        op: replace
        content: "export HOMEBREW=1\n"
"#,
    )?;

    let mut tags = BTreeSet::new();
    tags.insert("cluster".to_owned());
    let ctx = EvalContext {
        os: Some("linux".to_owned()),
        arch: Some("x86_64".to_owned()),
        env: Some("pod".to_owned()),
        host: Some("hq0".to_owned()),
        profile: None,
        role: Some("task-worker".to_owned()),
        harness: Some("gemini".to_owned()),
        model: Some("gemini-helium".to_owned()),
        tags,
    };

    let resolver = Resolver::new();
    let resolved = resolver.resolve_dir(dir.path(), "harness/gemini-helium", &ctx)?;

    // Topological order strictly from base to leaf.
    assert_eq!(
        resolved.provenance.evaluation_order,
        vec![
            "base/default",
            "org/ergon",
            "project/agent-dots",
            "role/task-worker",
            "harness/gemini-helium",
        ]
    );
    assert_eq!(resolved.trust_zone, TrustZone::PodWritable);

    // Priority precedence: Force > Normal > Default.
    assert_eq!(
        resolved.settings.get("locked_policy"),
        Some(&ScalarValue::String("strict".to_owned()))
    );
    assert_eq!(
        resolved.settings.get("default_shell"),
        Some(&ScalarValue::String("/bin/zsh".to_owned()))
    );
    assert_eq!(
        resolved.settings.get("max_memory_bytes"),
        Some(&ScalarValue::Int(23_500))
    );
    assert_eq!(resolved.lint_policy.max_memory_bytes, Some(23_500));
    assert_eq!(resolved.lint_policy.max_context_bytes, Some(16_000));

    // Deduplicated list operations and retirement enforcement:
    // "ponytail" was removed at Normal priority in org/ergon, so role/task-worker's Normal prepend
    // must NOT re-add it.
    assert_eq!(
        resolved.permissions.allow,
        vec!["Read", "Grep", "Glob", "Bash(cargo test *)"]
    );
    assert_eq!(resolved.permissions.deny, vec!["Bash(rm -rf *)"]);
    assert_eq!(
        resolved.plugins,
        vec!["rust-analyzer", "base-lint", "legacy-plugin"]
    );
    assert!(resolved.lint_policy.retired_plugins.contains("ponytail"));

    // Tombstone pruned legacy_jira and kept momento.
    assert!(!resolved.mcp_servers.contains_key("legacy_jira"));
    assert!(resolved.mcp_servers.contains_key("momento"));
    assert!(
        resolved
            .lint_policy
            .retired_mcp_servers
            .contains("legacy_jira")
    );

    // Non-matching macOS overlay was skipped and recorded.
    assert!(resolved.dotfiles.is_empty());
    assert_eq!(resolved.provenance.skipped.len(), 1);
    assert_eq!(
        resolved.provenance.skipped[0].key_path,
        "harness/gemini-helium.overlays[1]"
    );

    // Instructions assembled in topological order.
    let section_ids: Vec<&str> = resolved
        .instructions
        .iter()
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(section_ids, vec!["core", "project"]);

    // Provenance tracks winning node and shadowed history.
    let locked_prov = resolved
        .provenance
        .entries
        .get("settings.locked_policy")
        .ok_or("missing provenance for settings.locked_policy")?;
    assert_eq!(locked_prov.winning_node, "base/default");
    assert_eq!(locked_prov.priority, Priority::Force);
    assert_eq!(locked_prov.history.len(), 1);
    assert_eq!(locked_prov.history[0].node_id, "org/ergon");
    assert_eq!(locked_prov.history[0].operation, "shadowed");

    Ok(())
}

#[test]
fn cycle_detection_returns_exact_cycle_path_and_exit_code_4() -> TestResult {
    let dir = TempDir::new()?;

    write_node(
        dir.path(),
        "a.toml",
        "schema_version = 1\nid = \"node/a\"\nextends = [\"node/b\"]\n",
    )?;
    write_node(
        dir.path(),
        "b.yaml",
        "schema_version: 1\nid: node/b\nextends:\n  - node/c\n",
    )?;
    write_node(
        dir.path(),
        "c.json",
        r#"{"schema_version": 1, "id": "node/c", "extends": ["node/a"]}"#,
    )?;

    let resolver = Resolver::new();
    let err = resolver.resolve_dir(dir.path(), "node/a", &EvalContext::default());
    match err {
        Err(ResolutionError::CycleDetected { cycle }) => {
            assert_eq!(cycle, vec!["node/a", "node/b", "node/c", "node/a"]);
        }
        other => return Err(format!("expected CycleDetected, got {other:?}").into()),
    }

    // CLI returns exit code 4 with exact cycle path.
    let output = Command::new(BIN)
        .args(["--config-dir"])
        .arg(dir.path())
        .args(["--node", "node/a", "explain"])
        .output()?;
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("node/a -> node/b -> node/c -> node/a"));

    Ok(())
}

#[test]
fn sibling_same_priority_conflict_fails_loudly_with_both_files_and_exit_code_4() -> TestResult {
    let dir = TempDir::new()?;

    write_node(
        dir.path(),
        "base.toml",
        "schema_version = 1\nid = \"base\"\n",
    )?;
    write_node(
        dir.path(),
        "left.yaml",
        r#"schema_version: 1
id: branch/left
extends: [base]
settings:
  editor:
    value: vim
    priority: normal
"#,
    )?;
    write_node(
        dir.path(),
        "right.json",
        r#"{
  "schema_version": 1,
  "id": "branch/right",
  "extends": ["base"],
  "settings": {
    "editor": { "value": "emacs", "priority": "normal" }
  }
}
"#,
    )?;
    write_node(
        dir.path(),
        "leaf.toml",
        "schema_version = 1\nid = \"leaf\"\nextends = [\"branch/left\", \"branch/right\"]\n",
    )?;

    let resolver = Resolver::new();
    let err = resolver.resolve_dir(dir.path(), "leaf", &EvalContext::default());
    match err {
        Err(ResolutionError::Conflict(detail)) => {
            assert_eq!(detail.key_path, "settings.editor");
            assert_eq!(detail.first_node, "branch/left");
            assert_eq!(detail.second_node, "branch/right");
            assert_eq!(detail.priority, Priority::Normal);
        }
        other => return Err(format!("expected Conflict, got {other:?}").into()),
    }

    // CLI returns exit code 4 with both file paths and key path.
    let output = Command::new(BIN)
        .args(["--config-dir"])
        .arg(dir.path())
        .args(["--node", "leaf", "explain"])
        .output()?;
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("settings.editor"));
    assert!(stderr.contains("left.yaml"));
    assert!(stderr.contains("right.json"));

    Ok(())
}

#[test]
fn sibling_identical_values_unify_and_sibling_replace_conflicts() -> TestResult {
    let dir = TempDir::new()?;

    write_node(
        dir.path(),
        "base.toml",
        "schema_version = 1\nid = \"base\"\n",
    )?;
    write_node(
        dir.path(),
        "left.toml",
        r#"schema_version = 1
id = "left"
extends = ["base"]

[settings.shared]
value = "same"
priority = "normal"

[plugins]
op = "replace"
priority = "normal"
items = ["alpha"]
"#,
    )?;
    write_node(
        dir.path(),
        "right.toml",
        r#"schema_version = 1
id = "right"
extends = ["base"]

[settings.shared]
value = "same"
priority = "normal"

[plugins]
op = "replace"
priority = "normal"
items = ["beta"]
"#,
    )?;
    write_node(
        dir.path(),
        "leaf.toml",
        "schema_version = 1\nid = \"leaf\"\nextends = [\"left\", \"right\"]\n",
    )?;

    let resolver = Resolver::new();
    let err = resolver.resolve_dir(dir.path(), "leaf", &EvalContext::default());
    assert!(matches!(
        err,
        Err(ResolutionError::Conflict(ref detail)) if detail.key_path == "plugins"
    ));

    // Raising priority on right resolves the replace conflict while shared scalar unifies cleanly.
    write_node(
        dir.path(),
        "right.toml",
        r#"schema_version = 1
id = "right"
extends = ["base"]

[settings.shared]
value = "same"
priority = "normal"

[plugins]
op = "replace"
priority = "force"
items = ["beta"]
"#,
    )?;

    let resolved = resolver.resolve_dir(dir.path(), "leaf", &EvalContext::default())?;
    assert_eq!(
        resolved.settings.get("shared"),
        Some(&ScalarValue::String("same".to_owned()))
    );
    assert_eq!(resolved.plugins, vec!["beta"]);
    Ok(())
}

#[test]
fn tombstones_block_equal_priority_and_allow_resurrection_with_flag_or_higher_priority()
-> TestResult {
    let dir = TempDir::new()?;

    write_node(
        dir.path(),
        "base.toml",
        r#"schema_version = 1
id = "base"

[mcp_servers.alpha]
command = "alpha-v1"
priority = "default"

[mcp_servers.beta]
command = "beta-v1"
priority = "default"
"#,
    )?;
    write_node(
        dir.path(),
        "mid.toml",
        r#"schema_version = 1
id = "mid"
extends = ["base"]

[mcp_servers.alpha]
tombstone = true
priority = "normal"
reason = "deprecated"

[mcp_servers.beta]
tombstone = true
priority = "normal"
reason = "deprecated"
"#,
    )?;
    write_node(
        dir.path(),
        "leaf.toml",
        r#"schema_version = 1
id = "leaf"
extends = ["mid"]

[mcp_servers.alpha]
command = "alpha-v2"
priority = "normal"

[mcp_servers.beta]
command = "beta-v2"
priority = "normal"
resurrect = true
"#,
    )?;

    let resolver = Resolver::new();
    let resolved = resolver.resolve_dir(dir.path(), "leaf", &EvalContext::default())?;

    // alpha stays tombstoned because leaf did not set resurrect = true or raise priority.
    assert!(!resolved.mcp_servers.contains_key("alpha"));
    // beta is resurrected because leaf set resurrect = true.
    assert_eq!(
        resolved.mcp_servers.get("beta").map(|s| s.command.as_str()),
        Some("beta-v2")
    );
    Ok(())
}

#[test]
fn missing_parent_returns_exit_code_4() -> TestResult {
    let dir = TempDir::new()?;
    write_node(
        dir.path(),
        "orphan.toml",
        "schema_version = 1\nid = \"orphan\"\nextends = [\"does/not/exist\"]\n",
    )?;

    let output = Command::new(BIN)
        .args(["--config-dir"])
        .arg(dir.path())
        .args(["--node", "orphan", "explain"])
        .output()?;
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("does/not/exist"));
    Ok(())
}

#[test]
fn cli_explain_human_and_json_with_key_filter_and_show_skipped() -> TestResult {
    let dir = TempDir::new()?;
    scaffold(dir.path(), ManifestFormat::Toml, false)?;

    // Human-readable output filtered to permissions.allow
    let human = Command::new(BIN)
        .args(["--config-dir"])
        .arg(dir.path())
        .args([
            "--node",
            "role/task-worker",
            "--role",
            "task-worker",
            "--os",
            "linux",
            "--env",
            "pod",
            "explain",
            "--key",
            "permissions.allow",
            "--show-skipped",
        ])
        .output()?;
    assert_eq!(human.status.code(), Some(0));
    let stdout = String::from_utf8(human.stdout)?;
    assert!(stdout.contains("Target node: role/task-worker"));
    assert!(stdout.contains("base/default -> user/default -> role/task-worker"));
    assert!(stdout.contains("permissions.allow"));
    assert!(stdout.contains("winner: role/task-worker"));
    assert!(stdout.contains("history: base/default"));
    assert!(stdout.contains("Skipped blocks:"));

    // JSON output without key filter
    let json_out = Command::new(BIN)
        .args(["--config-dir"])
        .arg(dir.path())
        .args([
            "--node",
            "role/task-worker",
            "--role",
            "task-worker",
            "--os",
            "linux",
            "--env",
            "pod",
            "--json",
            "explain",
            "--show-skipped",
        ])
        .output()?;
    assert_eq!(json_out.status.code(), Some(0));
    let payload: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(payload["target_node"], "role/task-worker");
    assert_eq!(
        payload["resolved"]["permissions"]["allow"],
        serde_json::json!(["Read", "Grep", "Bash(cargo test *)"])
    );
    assert!(
        payload["provenance"]["skipped"]
            .as_array()
            .is_some_and(|arr| arr.len() == 1)
    );

    Ok(())
}

#[test]
fn identical_hierarchies_in_toml_yaml_json_produce_identical_resolved_config() -> TestResult {
    let toml_dir = TempDir::new()?;
    let yaml_dir = TempDir::new()?;
    let json_dir = TempDir::new()?;

    scaffold(toml_dir.path(), ManifestFormat::Toml, false)?;
    scaffold(yaml_dir.path(), ManifestFormat::Yaml, false)?;
    scaffold(json_dir.path(), ManifestFormat::Json, false)?;

    let ctx = EvalContext {
        os: Some("macos".to_owned()),
        arch: Some("aarch64".to_owned()),
        env: Some("host".to_owned()),
        host: Some("mbp".to_owned()),
        profile: None,
        role: Some("task-worker".to_owned()),
        harness: Some("claude".to_owned()),
        model: None,
        tags: BTreeSet::new(),
    };

    let resolver = Resolver::new();
    let r_toml = resolver
        .resolve_dir(toml_dir.path(), "role/task-worker", &ctx)?
        .without_source_paths();
    let r_yaml = resolver
        .resolve_dir(yaml_dir.path(), "role/task-worker", &ctx)?
        .without_source_paths();
    let r_json = resolver
        .resolve_dir(json_dir.path(), "role/task-worker", &ctx)?
        .without_source_paths();

    assert_eq!(r_toml, r_yaml);
    assert_eq!(r_toml, r_json);
    assert_eq!(
        serde_json::to_string_pretty(&r_toml)?,
        serde_json::to_string_pretty(&r_json)?
    );
    assert!(r_toml.dotfiles.contains_key("zshrc_local"));

    Ok(())
}
