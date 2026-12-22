use std::fs;
use std::process::Command;

use agent_dots::hooks::{HookOutcome, HookPolicy, HookReport, HookStage, run_hooks};
use agent_dots::ir::PackageHookSpec;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agent-dots")
}

fn write_manifest(dir: &TempDir, name: &str, body: &str) -> Result<(), Box<dyn std::error::Error>> {
    let path = dir.path().join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, body)?;
    Ok(())
}

#[test]
fn idempotent_hook_skips_install_when_check_succeeds() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let marker = tmp.path().join("installed.marker");
    let config_dir = TempDir::new()?;

    write_manifest(
        &config_dir,
        "base.toml",
        &format!(
            r#"
schema_version = 1
id = "base"

[[package_hooks]]
name = "already-there"
check_cmd = "true"
install_cmd = "touch '{}'"
"#,
            marker.display()
        ),
    )?;

    let output = Command::new(bin_path())
        .args([
            "--config-dir",
            config_dir.path().to_str().unwrap_or_default(),
            "--node",
            "base",
            "--json",
            "hooks",
        ])
        .output()?;

    assert!(output.status.success(), "expected exit 0: {output:?}");
    let report: HookReport = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].outcome, HookOutcome::AlreadyInstalled);
    assert_eq!(report.entries[0].stage, HookStage::PostApply);
    assert!(
        !marker.exists(),
        "install_cmd must not run when check exits 0"
    );
    Ok(())
}

#[test]
fn missing_tool_dry_run_then_live_install() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let marker = tmp.path().join("tool.installed");
    let config_dir = TempDir::new()?;

    write_manifest(
        &config_dir,
        "base.toml",
        &format!(
            r#"
schema_version = 1
id = "base"

[[package_hooks]]
name = "my-tool"
check_cmd = "test -f '{}'"
install_cmd = "touch '{}'"
stage = "pre_apply"
"#,
            marker.display(),
            marker.display()
        ),
    )?;

    let dry_output = Command::new(bin_path())
        .args([
            "--config-dir",
            config_dir.path().to_str().unwrap_or_default(),
            "--node",
            "base",
            "--json",
            "hooks",
            "--dry-run",
        ])
        .output()?;

    assert!(
        dry_output.status.success(),
        "expected exit 0: {dry_output:?}"
    );
    let dry_report: HookReport = serde_json::from_slice(&dry_output.stdout)?;
    assert_eq!(dry_report.entries[0].outcome, HookOutcome::WouldInstall);
    assert_eq!(dry_report.entries[0].stage, HookStage::PreApply);
    assert!(!marker.exists(), "dry-run must not execute install_cmd");

    let live_output = Command::new(bin_path())
        .args([
            "--config-dir",
            config_dir.path().to_str().unwrap_or_default(),
            "--node",
            "base",
            "--json",
            "hooks",
        ])
        .output()?;

    assert!(
        live_output.status.success(),
        "expected exit 0: {live_output:?}"
    );
    let live_report: HookReport = serde_json::from_slice(&live_output.stdout)?;
    assert_eq!(live_report.entries[0].outcome, HookOutcome::Installed);
    assert!(marker.exists(), "live run must execute install_cmd");

    // Re-running is now idempotent.
    let rerun_output = Command::new(bin_path())
        .args([
            "--config-dir",
            config_dir.path().to_str().unwrap_or_default(),
            "--node",
            "base",
            "--json",
            "hooks",
        ])
        .output()?;

    assert!(rerun_output.status.success());
    let rerun_report: HookReport = serde_json::from_slice(&rerun_output.stdout)?;
    assert_eq!(
        rerun_report.entries[0].outcome,
        HookOutcome::AlreadyInstalled
    );
    Ok(())
}

#[test]
fn failing_install_cmd_returns_structured_failure_and_nonzero_exit()
-> Result<(), Box<dyn std::error::Error>> {
    let config_dir = TempDir::new()?;

    write_manifest(
        &config_dir,
        "base.toml",
        r#"
schema_version = 1
id = "base"

[[package_hooks]]
name = "broken-tool"
check_cmd = "false"
install_cmd = "echo boom >&2; exit 42"
"#,
    )?;

    let output = Command::new(bin_path())
        .args([
            "--config-dir",
            config_dir.path().to_str().unwrap_or_default(),
            "--node",
            "base",
            "--json",
            "hooks",
        ])
        .output()?;

    assert!(!output.status.success(), "expected non-zero exit");
    let report: HookReport = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].outcome, HookOutcome::Failed);
    assert_eq!(report.entries[0].install_exit_code, Some(42));
    assert_eq!(report.entries[0].stderr.as_deref(), Some("boom"));
    Ok(())
}

#[test]
fn apply_no_hooks_skips_hook_execution() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let marker = tmp.path().join("should-not-exist");
    let config_dir = TempDir::new()?;
    let state_dir = TempDir::new()?;
    let target_dir = TempDir::new()?;

    write_manifest(
        &config_dir,
        "base.toml",
        &format!(
            r#"
schema_version = 1
id = "base"

[[package_hooks]]
name = "skipped-on-apply"
check_cmd = "false"
install_cmd = "touch '{}'"
"#,
            marker.display()
        ),
    )?;

    let output = Command::new(bin_path())
        .args([
            "--config-dir",
            config_dir.path().to_str().unwrap_or_default(),
            "--state-dir",
            state_dir.path().to_str().unwrap_or_default(),
            "--target-dir",
            target_dir.path().to_str().unwrap_or_default(),
            "--node",
            "base",
            "apply",
            "--no-hooks",
        ])
        .output()?;

    assert!(output.status.success(), "expected exit 0: {output:?}");
    assert!(!marker.exists(), "--no-hooks must skip installer hooks");
    Ok(())
}

#[test]
fn policy_rejects_empty_and_disallowed_commands() {
    let empty_hook = PackageHookSpec {
        name: "empty".to_owned(),
        check_cmd: "   ".to_owned(),
        install_cmd: "true".to_owned(),
        stage: HookStage::PostApply,
    };
    assert!(run_hooks("base", &[empty_hook], None, false, &HookPolicy::default()).is_err());

    let policy = HookPolicy {
        disallowed_patterns: vec!["rm -rf /".to_owned()],
        secret_values: vec!["super-secret-token".to_owned()],
    };
    let bad_hook = PackageHookSpec {
        name: "danger".to_owned(),
        check_cmd: "false".to_owned(),
        install_cmd: "rm -rf /".to_owned(),
        stage: HookStage::PostApply,
    };
    assert!(run_hooks("base", &[bad_hook], None, false, &policy).is_err());
}
