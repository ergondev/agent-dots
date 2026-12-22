use std::fs;
use std::process::Command;

use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_agent-dots");

#[test]
fn cli_init_default_toml() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let output = Command::new(BIN).arg("init").arg(dir.path()).output()?;

    assert_eq!(output.status.code(), Some(0));
    assert!(dir.path().join("nodes/base/default.toml").is_file());
    assert!(dir.path().join("nodes/users/default.toml").is_file());
    assert!(dir.path().join("nodes/roles/task-worker.toml").is_file());

    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("Initialized toml starter hierarchy"));
    Ok(())
}

#[test]
fn cli_init_yaml_and_json_formats() -> Result<(), Box<dyn std::error::Error>> {
    let yaml_dir = TempDir::new()?;
    let yaml_out = Command::new(BIN)
        .args(["init", "--format", "yaml"])
        .arg(yaml_dir.path())
        .output()?;
    assert_eq!(yaml_out.status.code(), Some(0));
    assert!(yaml_dir.path().join("nodes/base/default.yaml").is_file());
    assert!(yaml_dir.path().join("nodes/users/default.yaml").is_file());
    assert!(
        yaml_dir
            .path()
            .join("nodes/roles/task-worker.yaml")
            .is_file()
    );

    let json_dir = TempDir::new()?;
    let json_out = Command::new(BIN)
        .args(["--json", "init", "--format", "json"])
        .arg(json_dir.path())
        .output()?;
    assert_eq!(json_out.status.code(), Some(0));

    let report: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(report["format"], "json");
    let files = report["files"]
        .as_array()
        .ok_or("expected files array in JSON output")?;
    assert_eq!(files.len(), 3);

    for rel in [
        "nodes/base/default.json",
        "nodes/users/default.json",
        "nodes/roles/task-worker.json",
    ] {
        let raw = fs::read_to_string(json_dir.path().join(rel))?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(parsed["schema_version"], 1);
    }
    Ok(())
}

#[test]
fn cli_init_respects_force_flag() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;

    let first = Command::new(BIN).arg("init").arg(dir.path()).output()?;
    assert_eq!(first.status.code(), Some(0));

    let second = Command::new(BIN).arg("init").arg(dir.path()).output()?;
    assert_eq!(second.status.code(), Some(1));
    let stderr = String::from_utf8(second.stderr)?;
    assert!(stderr.contains("--force"));

    let forced = Command::new(BIN)
        .args(["init", "--force"])
        .arg(dir.path())
        .output()?;
    assert_eq!(forced.status.code(), Some(0));
    Ok(())
}

#[test]
fn cli_stub_commands_return_clean_not_implemented() -> Result<(), Box<dyn std::error::Error>> {
    for subcmd in ["explain", "diff", "apply", "rollback"] {
        let output = Command::new(BIN).args(["--json", subcmd]).output()?;
        assert_eq!(output.status.code(), Some(1));

        let payload: serde_json::Value = serde_json::from_slice(&output.stderr)?;
        assert_eq!(payload["exit_code"], 1);
        let msg = payload["error"]
            .as_str()
            .ok_or("expected error string in JSON stderr")?;
        assert!(msg.contains(subcmd));
        assert!(msg.contains("not yet implemented"));
    }
    Ok(())
}

#[test]
fn cli_unknown_subcommand_exits_with_code_2() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(BIN).arg("nonexistent-subcommand").output()?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}
