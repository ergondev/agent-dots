use std::path::Path;

use agent_dots::frontend::{
    EnvValue, FrontendError, FrontendRegistry, ListOp, Priority, RawEntry, ScalarValue, SecretRef,
    TrustZone,
};
use agent_dots::init::{ManifestFormat, scaffold};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const RFC_TASK_WORKER_TOML: &str = r#"schema_version = 1
id = "role/task-worker"
extends = ["project/agent-dots", "org/ergon-base"]

[selectors]
role = ["task-worker"]
os = ["linux", "macos"]
env = ["host", "pod"]

[meta]
trust_zone = "pod-writable"

[settings.max_context_bytes]
value = 16000
priority = "force"

[settings.default_shell]
value = "/bin/zsh"
priority = "default"

[permissions.allow]
op = "append"
priority = "normal"
items = ["Read", "Grep", "Bash(cargo test *)"]

[permissions.deny]
op = "prepend"
priority = "force"
items = ["Bash(git *)", "Bash(rm -rf *)"]

[plugins]
op = "remove"
priority = "normal"
items = ["ponytail", "vercel@claude-plugins-official"]

[mcp_servers.momento]
command = "momento-mcp"
args = ["--readonly"]
priority = "normal"

[mcp_servers.momento.env]
MOMENTO_TOKEN = "secret://cloudwarden/momento_ro_token"

[mcp_servers.legacy_jira]
tombstone = true
reason = "Retired in favour of Momento"

[[overlays]]
when = { harness = ["gemini"], model = ["gemini-helium"] }
[overlays.settings.max_memory_bytes]
value = 23500
priority = "force"

[[overlays]]
when = { os = ["macos"], env = ["host"] }
[overlays.dotfiles.zshrc_extras]
target = "~/.zshrc.local"
mode = "0644"
op = "replace"
content = "export PATH=\"/opt/homebrew/bin:$PATH\"\n"
"#;

const RFC_TASK_WORKER_YAML: &str = r#"schema_version: 1
id: role/task-worker
extends:
  - project/agent-dots
  - org/ergon-base

selectors:
  role: [task-worker]
  os: [linux, macos]
  env: [host, pod]

meta:
  trust_zone: pod-writable

settings:
  max_context_bytes:
    value: 16000
    priority: force
  default_shell:
    value: /bin/zsh
    priority: default

permissions:
  allow:
    op: append
    priority: normal
    items:
      - Read
      - Grep
      - "Bash(cargo test *)"
  deny:
    op: prepend
    priority: force
    items:
      - "Bash(git *)"
      - "Bash(rm -rf *)"

plugins:
  op: remove
  priority: normal
  items:
    - ponytail
    - vercel@claude-plugins-official

mcp_servers:
  momento:
    command: momento-mcp
    args: ["--readonly"]
    priority: normal
    env:
      MOMENTO_TOKEN: "secret://cloudwarden/momento_ro_token"
  legacy_jira:
    tombstone: true
    reason: Retired in favour of Momento

overlays:
  - when:
      harness: [gemini]
      model: [gemini-helium]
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
        content: |
          export PATH="/opt/homebrew/bin:$PATH"
"#;

const RFC_TASK_WORKER_JSON: &str = r#"{
  "schema_version": 1,
  "id": "role/task-worker",
  "extends": ["project/agent-dots", "org/ergon-base"],
  "selectors": {
    "role": ["task-worker"],
    "os": ["linux", "macos"],
    "env": ["host", "pod"]
  },
  "meta": {
    "trust_zone": "pod-writable"
  },
  "settings": {
    "max_context_bytes": { "value": 16000, "priority": "force" },
    "default_shell": { "value": "/bin/zsh", "priority": "default" }
  },
  "permissions": {
    "allow": {
      "op": "append",
      "priority": "normal",
      "items": ["Read", "Grep", "Bash(cargo test *)"]
    },
    "deny": {
      "op": "prepend",
      "priority": "force",
      "items": ["Bash(git *)", "Bash(rm -rf *)"]
    }
  },
  "plugins": {
    "op": "remove",
    "priority": "normal",
    "items": ["ponytail", "vercel@claude-plugins-official"]
  },
  "mcp_servers": {
    "momento": {
      "command": "momento-mcp",
      "args": ["--readonly"],
      "priority": "normal",
      "env": {
        "MOMENTO_TOKEN": "secret://cloudwarden/momento_ro_token"
      }
    },
    "legacy_jira": {
      "tombstone": true,
      "reason": "Retired in favour of Momento"
    }
  },
  "overlays": [
    {
      "when": { "harness": ["gemini"], "model": ["gemini-helium"] },
      "settings": {
        "max_memory_bytes": { "value": 23500, "priority": "force" }
      }
    },
    {
      "when": { "os": ["macos"], "env": ["host"] },
      "dotfiles": {
        "zshrc_extras": {
          "target": "~/.zshrc.local",
          "mode": "0644",
          "op": "replace",
          "content": "export PATH=\"/opt/homebrew/bin:$PATH\"\n"
        }
      }
    }
  ]
}
"#;

#[test]
fn rfc_task_worker_produces_identical_raw_node_across_toml_yaml_yml_and_json() -> TestResult {
    let registry = FrontendRegistry::with_defaults();

    let toml_node = registry.parse_str(
        Path::new("nodes/roles/task-worker.toml"),
        RFC_TASK_WORKER_TOML,
    )?;
    let yaml_node = registry.parse_str(
        Path::new("nodes/roles/task-worker.yaml"),
        RFC_TASK_WORKER_YAML,
    )?;
    let yml_node = registry.parse_str(
        Path::new("nodes/roles/task-worker.yml"),
        RFC_TASK_WORKER_YAML,
    )?;
    let json_node = registry.parse_str(
        Path::new("nodes/roles/task-worker.json"),
        RFC_TASK_WORKER_JSON,
    )?;

    // Exact AST equality independent of source path / line numbers.
    assert_eq!(toml_node.without_spans(), yaml_node.without_spans());
    assert_eq!(yaml_node.without_spans(), yml_node.without_spans());
    assert_eq!(toml_node.without_spans(), json_node.without_spans());

    // Byte-identical JSON serialization of the canonical RawNode.
    let toml_json = serde_json::to_string_pretty(&toml_node.without_spans())?;
    let yaml_json = serde_json::to_string_pretty(&yaml_node.without_spans())?;
    let json_json = serde_json::to_string_pretty(&json_node.without_spans())?;
    assert_eq!(toml_json, yaml_json);
    assert_eq!(toml_json, json_json);

    // Every parsed field carries a SourceSpan with matching key sets across formats.
    let toml_keys: Vec<&String> = toml_node.field_spans.keys().collect();
    let yaml_keys: Vec<&String> = yaml_node.field_spans.keys().collect();
    let json_keys: Vec<&String> = json_node.field_spans.keys().collect();
    assert_eq!(toml_keys, yaml_keys);
    assert_eq!(toml_keys, json_keys);
    assert!(toml_node.source.is_some());
    assert!(
        toml_node
            .field_spans
            .contains_key("settings.max_context_bytes")
    );
    assert!(
        toml_node
            .field_spans
            .contains_key("mcp_servers.momento.env.MOMENTO_TOKEN")
    );
    assert!(
        toml_node
            .field_spans
            .contains_key("overlays[1].dotfiles.zshrc_extras")
    );
    for span in toml_node.field_spans.values() {
        assert_eq!(span.path, Path::new("nodes/roles/task-worker.toml"));
        assert!(span.line.is_some());
    }

    // Spot-check key AST details.
    assert_eq!(toml_node.schema_version, 1);
    assert_eq!(toml_node.id, "role/task-worker");
    assert_eq!(
        toml_node.extends,
        vec!["project/agent-dots", "org/ergon-base"]
    );
    assert_eq!(toml_node.meta.trust_zone, Some(TrustZone::PodWritable));

    match toml_node.settings.get("max_context_bytes") {
        Some(RawEntry::Live(setting)) => {
            assert_eq!(setting.value, ScalarValue::Int(16_000));
            assert_eq!(setting.priority, Priority::Force);
        }
        other => return Err(format!("unexpected max_context_bytes: {other:?}").into()),
    }

    match toml_node.settings.get("default_shell") {
        Some(RawEntry::Live(setting)) => {
            assert_eq!(setting.value, ScalarValue::String("/bin/zsh".to_owned()));
            assert_eq!(setting.priority, Priority::Default);
        }
        other => return Err(format!("unexpected default_shell: {other:?}").into()),
    }

    let allow = toml_node
        .permissions
        .allow
        .as_ref()
        .ok_or("missing permissions.allow")?;
    assert_eq!(allow.op, ListOp::Append);
    assert_eq!(allow.priority, Priority::Normal);
    assert_eq!(allow.items, vec!["Read", "Grep", "Bash(cargo test *)"]);

    let deny = toml_node
        .permissions
        .deny
        .as_ref()
        .ok_or("missing permissions.deny")?;
    assert_eq!(deny.op, ListOp::Prepend);
    assert_eq!(deny.priority, Priority::Force);

    let plugins = toml_node.plugins.as_ref().ok_or("missing plugins")?;
    assert_eq!(plugins.op, ListOp::Remove);
    assert_eq!(
        plugins.items,
        vec!["ponytail", "vercel@claude-plugins-official"]
    );

    match toml_node.mcp_servers.get("momento") {
        Some(RawEntry::Live(server)) => {
            assert_eq!(server.command, "momento-mcp");
            assert_eq!(server.args, vec!["--readonly"]);
            assert_eq!(
                server.env.get("MOMENTO_TOKEN"),
                Some(&EnvValue::Secret(SecretRef {
                    store: "cloudwarden".to_owned(),
                    key: "momento_ro_token".to_owned(),
                }))
            );
        }
        other => return Err(format!("unexpected mcp_servers.momento: {other:?}").into()),
    }

    match toml_node.mcp_servers.get("legacy_jira") {
        Some(RawEntry::Tombstone(tombstone)) => {
            assert!(tombstone.tombstone);
            assert_eq!(tombstone.priority, Priority::Normal);
            assert_eq!(
                tombstone.reason.as_deref(),
                Some("Retired in favour of Momento")
            );
        }
        other => return Err(format!("unexpected mcp_servers.legacy_jira: {other:?}").into()),
    }

    assert_eq!(toml_node.overlays.len(), 2);
    assert_eq!(toml_node.overlays[0].when.harness, vec!["gemini"]);
    assert_eq!(toml_node.overlays[0].when.model, vec!["gemini-helium"]);
    match toml_node.overlays[1].dotfiles.get("zshrc_extras") {
        Some(RawEntry::Live(dotfile)) => {
            assert_eq!(dotfile.target, "~/.zshrc.local");
            assert_eq!(dotfile.mode.as_deref(), Some("0644"));
            assert_eq!(dotfile.op, Some(ListOp::Replace));
            assert_eq!(
                dotfile.content.as_deref(),
                Some("export PATH=\"/opt/homebrew/bin:$PATH\"\n")
            );
        }
        other => return Err(format!("unexpected zshrc_extras: {other:?}").into()),
    }

    Ok(())
}

#[test]
fn scaffolded_init_hierarchies_have_cross_format_parity() -> TestResult {
    let registry = FrontendRegistry::with_defaults();
    let toml_dir = TempDir::new()?;
    let yaml_dir = TempDir::new()?;
    let json_dir = TempDir::new()?;

    let toml_report = scaffold(toml_dir.path(), ManifestFormat::Toml, false)?;
    let yaml_report = scaffold(yaml_dir.path(), ManifestFormat::Yaml, false)?;
    let json_report = scaffold(json_dir.path(), ManifestFormat::Json, false)?;

    assert_eq!(toml_report.files.len(), 3);
    assert_eq!(yaml_report.files.len(), 3);
    assert_eq!(json_report.files.len(), 3);

    for idx in 0..3 {
        let toml_node = registry.parse_file(&toml_report.files[idx].path)?;
        let yaml_node = registry.parse_file(&yaml_report.files[idx].path)?;
        let json_node = registry.parse_file(&json_report.files[idx].path)?;

        assert_eq!(toml_node.without_spans(), yaml_node.without_spans());
        assert_eq!(toml_node.without_spans(), json_node.without_spans());
    }

    Ok(())
}

#[test]
fn extended_ast_features_have_cross_format_parity() -> TestResult {
    let toml_src = r#"schema_version = 1
id = "host/workstation"

[settings.enabled]
value = true
priority = "normal"

[settings.api_key]
value = "secret://env/API_KEY"
priority = "force"
resurrect = true

[settings.old_flag]
tombstone = true
priority = "force"
reason = "Removed"

[permissions.ask]
op = "replace"
priority = "normal"
items = ["Bash(git push *)"]

[hooks.guard]
event = "PreToolUse"
matcher = "Bash"
command = "agent-guard"
action = "deny"
priority = "force"

[hooks.legacy_hook]
tombstone = true
reason = "Replaced by guard"

[[instructions]]
id = "core-rules"
heading = "Core Rules"
content = "Always test changes."
priority = "normal"

[[package_hooks]]
name = "ripgrep"
check_cmd = "command -v rg"
install_cmd = "brew install ripgrep"
priority = "default"
[package_hooks.selectors]
os = ["macos"]
"#;

    let yaml_src = r#"schema_version: 1
id: host/workstation

settings:
  enabled:
    value: true
    priority: normal
  api_key:
    value: "secret://env/API_KEY"
    priority: force
    resurrect: true
  old_flag:
    tombstone: true
    priority: force
    reason: Removed

permissions:
  ask:
    op: replace
    priority: normal
    items:
      - "Bash(git push *)"

hooks:
  guard:
    event: PreToolUse
    matcher: Bash
    command: agent-guard
    action: deny
    priority: force
  legacy_hook:
    tombstone: true
    reason: Replaced by guard

instructions:
  - id: core-rules
    heading: Core Rules
    content: Always test changes.
    priority: normal

package_hooks:
  - name: ripgrep
    check_cmd: command -v rg
    install_cmd: brew install ripgrep
    priority: default
    selectors:
      os: [macos]
"#;

    let json_src = r#"{
  "schema_version": 1,
  "id": "host/workstation",
  "settings": {
    "enabled": { "value": true, "priority": "normal" },
    "api_key": { "value": "secret://env/API_KEY", "priority": "force", "resurrect": true },
    "old_flag": { "tombstone": true, "priority": "force", "reason": "Removed" }
  },
  "permissions": {
    "ask": { "op": "replace", "priority": "normal", "items": ["Bash(git push *)"] }
  },
  "hooks": {
    "guard": {
      "event": "PreToolUse",
      "matcher": "Bash",
      "command": "agent-guard",
      "action": "deny",
      "priority": "force"
    },
    "legacy_hook": {
      "tombstone": true,
      "reason": "Replaced by guard"
    }
  },
  "instructions": [
    {
      "id": "core-rules",
      "heading": "Core Rules",
      "content": "Always test changes.",
      "priority": "normal"
    }
  ],
  "package_hooks": [
    {
      "name": "ripgrep",
      "check_cmd": "command -v rg",
      "install_cmd": "brew install ripgrep",
      "priority": "default",
      "selectors": { "os": ["macos"] }
    }
  ]
}
"#;

    let registry = FrontendRegistry::with_defaults();
    let toml_node = registry.parse_str(Path::new("host.toml"), toml_src)?;
    let yaml_node = registry.parse_str(Path::new("host.yaml"), yaml_src)?;
    let json_node = registry.parse_str(Path::new("host.json"), json_src)?;

    assert_eq!(toml_node.without_spans(), yaml_node.without_spans());
    assert_eq!(toml_node.without_spans(), json_node.without_spans());

    match toml_node.settings.get("api_key") {
        Some(RawEntry::Live(setting)) => {
            assert_eq!(
                setting.value,
                ScalarValue::Secret(SecretRef {
                    store: "env".to_owned(),
                    key: "API_KEY".to_owned(),
                })
            );
            assert!(setting.resurrect);
        }
        other => return Err(format!("unexpected api_key setting: {other:?}").into()),
    }

    assert!(matches!(
        toml_node.settings.get("old_flag"),
        Some(RawEntry::Tombstone(_))
    ));
    assert!(matches!(
        toml_node.hooks.get("legacy_hook"),
        Some(RawEntry::Tombstone(_))
    ));

    Ok(())
}

#[test]
fn frontends_report_structured_errors_for_invalid_manifests() {
    let registry = FrontendRegistry::with_defaults();

    // Unsupported schema version.
    let bad_version = registry.parse_str(
        Path::new("bad.toml"),
        "schema_version = 2\nid = \"base/default\"\n",
    );
    assert!(matches!(
        bad_version,
        Err(FrontendError::UnsupportedSchemaVersion {
            version: 2,
            supported: 1,
            ..
        })
    ));

    // Empty node id.
    let empty_id = registry.parse_str(
        Path::new("empty.json"),
        r#"{"schema_version": 1, "id": "  "}"#,
    );
    assert!(matches!(empty_id, Err(FrontendError::EmptyNodeId { .. })));

    // Empty extends entry.
    let empty_parent = registry.parse_str(
        Path::new("parent.yaml"),
        "schema_version: 1\nid: a\nextends:\n  - \"\"\n",
    );
    assert!(matches!(
        empty_parent,
        Err(FrontendError::InvalidField { ref key_path, .. }) if key_path == "extends[0]"
    ));

    // Malformed secret:// URI.
    let bad_secret = registry.parse_str(
        Path::new("secret.toml"),
        "schema_version = 1\nid = \"a\"\n[settings.tok]\nvalue = \"secret://missing_key\"\n",
    );
    assert!(matches!(
        bad_secret,
        Err(FrontendError::Parse { format: "toml", .. })
    ));

    // Mixing tombstone = true with live fields fails loudly.
    let mixed_tombstone = registry.parse_str(
        Path::new("mixed.json"),
        r#"{
            "schema_version": 1,
            "id": "a",
            "mcp_servers": {
                "bad": { "tombstone": true, "command": "foo" }
            }
        }"#,
    );
    assert!(matches!(
        mixed_tombstone,
        Err(FrontendError::Parse { format: "json", .. })
    ));

    // Unknown top-level field rejected.
    let unknown_field = registry.parse_str(
        Path::new("unknown.yaml"),
        "schema_version: 1\nid: a\nextra_typo: true\n",
    );
    assert!(matches!(
        unknown_field,
        Err(FrontendError::Parse { format: "yaml", .. })
    ));

    // Syntax error includes line number.
    let syntax_err = registry.parse_str(Path::new("broken.json"), "{\n  \"schema_version\": [\n}");
    assert!(matches!(
        syntax_err,
        Err(FrontendError::Parse {
            format: "json",
            ref span,
            ..
        }) if span.line.is_some()
    ));

    // Missing file on disk returns FrontendError::Io.
    let missing_file = registry.parse_file(Path::new("/nonexistent/agent-dots/node.toml"));
    assert!(matches!(missing_file, Err(FrontendError::Io { .. })));
}
