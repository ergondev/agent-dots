use std::fs;
use std::process::Command;

use agent_dots::error::exit_code;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_agent-dots");

fn write_file(path: &std::path::Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

#[test]
fn m1_end_to_end_multiformat_explain_diff_apply_rollback() -> Result<(), Box<dyn std::error::Error>>
{
    let sandbox = TempDir::new()?;
    let config_dir = sandbox.path().join("config");
    let state_dir = sandbox.path().join("state");
    let target_dir = sandbox.path().join("home");
    fs::create_dir_all(&config_dir)?;
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&target_dir)?;

    // 1. TOML base node
    write_file(
        &config_dir.join("nodes/base/default.toml"),
        r#"schema_version = 1
id = "base/default"

[settings.theme]
value = "light"
priority = "default"

[[instructions]]
id = "base-core"
heading = "Base"
content = "Base rule: keep commits atomic."
priority = "default"
"#,
    )?;

    // 2. YAML role node extending TOML base
    write_file(
        &config_dir.join("nodes/roles/developer.yaml"),
        r#"schema_version: 1
id: role/developer
extends:
  - base/default

permissions:
  allow:
    op: append
    priority: normal
    items:
      - Read
      - Grep

instructions:
  - id: role-core
    heading: Role
    content: "Role rule: run cargo test before opening a PR."
    priority: normal
"#,
    )?;

    // 3. JSON overlay extending YAML role for linux
    write_file(
        &config_dir.join("nodes/overlays/linux.json"),
        r#"{
  "schema_version": 1,
  "id": "overlay/linux",
  "extends": ["role/developer"],
  "selectors": {
    "os": ["linux"]
  },
  "settings": {
    "theme": {
      "value": "dark",
      "priority": "force"
    }
  },
  "instructions": [
    {
      "id": "linux-overlay",
      "heading": "Linux",
      "content": "Overlay rule: linux environment active.",
      "priority": "force"
    }
  ]
}
"#,
    )?;

    let config_str = config_dir.to_str().ok_or("non-utf8 config_dir")?;
    let state_str = state_dir.to_str().ok_or("non-utf8 state_dir")?;
    let target_str = target_dir.to_str().ok_or("non-utf8 target_dir")?;

    // Verify `explain --json` provenance across TOML + YAML + JSON.
    let explain_out = Command::new(BIN)
        .args([
            "--json",
            "--config-dir",
            config_str,
            "--state-dir",
            state_str,
            "--target-dir",
            target_str,
            "--node",
            "overlay/linux",
            "--os",
            "linux",
            "explain",
        ])
        .output()?;
    assert_eq!(
        explain_out.status.code(),
        Some(i32::from(exit_code::SUCCESS)),
        "explain stderr: {}",
        String::from_utf8_lossy(&explain_out.stderr)
    );
    let explain_json: serde_json::Value = serde_json::from_slice(&explain_out.stdout)?;
    assert_eq!(explain_json["target_node"], "overlay/linux");
    assert_eq!(
        explain_json["resolved"]["settings"]["theme"]["string"],
        "dark"
    );

    let provenance_str = String::from_utf8(explain_out.stdout.to_vec())?;
    assert!(provenance_str.contains("base/default"));
    assert!(provenance_str.contains("role/developer"));
    assert!(provenance_str.contains("overlay/linux"));

    // Verify `diff --check` detects pending changes (exit code 3).
    let diff_before = Command::new(BIN)
        .args([
            "--config-dir",
            config_str,
            "--state-dir",
            state_str,
            "--target-dir",
            target_str,
            "--node",
            "overlay/linux",
            "--os",
            "linux",
            "diff",
            "--check",
        ])
        .output()?;
    assert_eq!(
        diff_before.status.code(),
        Some(i32::from(exit_code::DRIFT_OR_CONFLICT)),
        "expected drift before apply, stderr: {}",
        String::from_utf8_lossy(&diff_before.stderr)
    );

    // Apply projected outputs for Claude Code, Codex, and Gemini.
    let apply_out = Command::new(BIN)
        .args([
            "--config-dir",
            config_str,
            "--state-dir",
            state_str,
            "--target-dir",
            target_str,
            "--node",
            "overlay/linux",
            "--os",
            "linux",
            "apply",
        ])
        .output()?;
    assert_eq!(
        apply_out.status.code(),
        Some(i32::from(exit_code::SUCCESS)),
        "apply stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );

    // Confirm Claude Code, Codex, and Gemini instruction files were projected.
    let claude_md = target_dir.join("CLAUDE.md");
    let codex_md = target_dir.join("AGENTS.md");
    let gemini_md = target_dir.join("GEMINI.md");
    for path in [&claude_md, &codex_md, &gemini_md] {
        assert!(path.is_file(), "expected projected file {}", path.display());
        let content = fs::read_to_string(path)?;
        assert!(content.contains("Base rule: keep commits atomic."));
        assert!(content.contains("Role rule: run cargo test before opening a PR."));
        assert!(content.contains("Overlay rule: linux environment active."));
    }

    // Verify `diff --check` is clean after apply (exit code 0).
    let diff_after = Command::new(BIN)
        .args([
            "--config-dir",
            config_str,
            "--state-dir",
            state_str,
            "--target-dir",
            target_str,
            "--node",
            "overlay/linux",
            "--os",
            "linux",
            "diff",
            "--check",
        ])
        .output()?;
    assert_eq!(
        diff_after.status.code(),
        Some(i32::from(exit_code::SUCCESS)),
        "expected clean diff after apply, stdout: {}, stderr: {}",
        String::from_utf8_lossy(&diff_after.stdout),
        String::from_utf8_lossy(&diff_after.stderr)
    );

    // Verify `rollback` restores cleanly (exit code 0) and removes projected files.
    let rollback_out = Command::new(BIN)
        .args([
            "--config-dir",
            config_str,
            "--state-dir",
            state_str,
            "--target-dir",
            target_str,
            "rollback",
        ])
        .output()?;
    assert_eq!(
        rollback_out.status.code(),
        Some(i32::from(exit_code::SUCCESS)),
        "rollback stderr: {}",
        String::from_utf8_lossy(&rollback_out.stderr)
    );
    assert!(
        !claude_md.exists(),
        "expected Claude file removed on rollback"
    );
    assert!(
        !codex_md.exists(),
        "expected Codex file removed on rollback"
    );
    assert!(
        !gemini_md.exists(),
        "expected Gemini file removed on rollback"
    );

    Ok(())
}
