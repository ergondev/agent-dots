use std::fs;
use std::path::Path;
use std::process::Command;

use agent_dots::adapter::TargetScope;
use agent_dots::secrets::ResolverRegistry;
use agent_dots::sync::{ApplyReport, DiffReport, ExportOptions, ExportReport};
use agent_dots::{DotsClient, ResolveRequest, SyncOptions, sha256_hex};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agent-dots")
}

fn write_file(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn run_cli(args: &[&str], state_dir: &Path) -> TestResult<std::process::Output> {
    let output = Command::new(bin_path())
        .args(args)
        .env("AGENT_DOTS_STATE_DIR", state_dir)
        .output()?;
    Ok(output)
}

#[test]
fn export_is_deterministic_preserves_modes_and_creates_no_state() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg");
    let state_dir = tmp.path().join("state");
    let out_a = tmp.path().join("out_a");
    let out_b = tmp.path().join("out_b");

    write_file(
        &cfg.join("base.toml"),
        r##"
schema_version = 1
id = "base"

[[instructions]]
id = "core"
heading = "Core"
content = "Deterministic instructions."

[dotfiles.helper_script]
target = "bin/helper.sh"
content = "#!/bin/sh\necho ok\n"
mode = "0755"
"##,
    )?;

    let first = run_cli(
        &[
            "--config-dir",
            cfg.to_str().ok_or("non-utf8 cfg")?,
            "--node",
            "base",
            "--harness",
            "claude",
            "--json",
            "export",
            "--out",
            out_a.to_str().ok_or("non-utf8 out_a")?,
        ],
        &state_dir,
    )?;
    assert!(
        first.status.success(),
        "first export failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let report_a: ExportReport = serde_json::from_slice(&first.stdout)?;

    let second = run_cli(
        &[
            "--config-dir",
            cfg.to_str().ok_or("non-utf8 cfg")?,
            "--node",
            "base",
            "--harness",
            "claude",
            "--json",
            "export",
            "--out",
            out_b.to_str().ok_or("non-utf8 out_b")?,
        ],
        &state_dir,
    )?;
    assert!(
        second.status.success(),
        "second export failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let report_b: ExportReport = serde_json::from_slice(&second.stdout)?;

    // Deterministic hashes and lexicographically sorted file entries.
    assert_eq!(report_a.manifest_sha256, report_b.manifest_sha256);
    assert_eq!(report_a.files, report_b.files);
    assert_eq!(report_a.redacted_secret_count, 0);
    assert!(report_a.files.windows(2).all(|w| w[0].path < w[1].path));

    // Per-file SHA-256 matches actual file bytes on disk.
    for entry in &report_a.files {
        let bytes = fs::read(out_a.join(&entry.path))?;
        assert_eq!(entry.sha256, sha256_hex(&bytes));
        assert_eq!(entry.size_bytes, bytes.len());
    }

    // Zero host state created.
    assert!(
        !state_dir.exists(),
        "export must not create or mutate state dir"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(out_a.join("bin/helper.sh"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    Ok(())
}

#[test]
fn export_rejects_secrets_by_default_and_redacts_when_requested() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg");
    let state_dir = tmp.path().join("state");
    let out_reject = tmp.path().join("out_reject");
    let out_redact = tmp.path().join("out_redact");

    write_file(
        &cfg.join("secret_node.toml"),
        r#"
schema_version = 1
id = "secret_node"

[mcp_servers.api]
command = "node"
args = ["server.js"]
[mcp_servers.api.env]
API_TOKEN = "secret://env/TEST_EXPORT_SECRET_TOKEN"
"#,
    )?;

    // Ensure a live secret exists in the child process env; export MUST NOT leak it.
    let secret_plaintext = "super-secret-live-token-never-export";
    let rejected = Command::new(bin_path())
        .args([
            "--config-dir",
            cfg.to_str().ok_or("non-utf8 cfg")?,
            "--node",
            "secret_node",
            "--harness",
            "opencode",
            "export",
            "--out",
            out_reject.to_str().ok_or("non-utf8 out_reject")?,
        ])
        .env("AGENT_DOTS_STATE_DIR", &state_dir)
        .env("TEST_EXPORT_SECRET_TOKEN", secret_plaintext)
        .output()?;
    assert_eq!(
        rejected.status.code(),
        Some(5),
        "expected exit code 5 on unredacted secret:// export, stderr: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert!(
        !out_reject.exists(),
        "rejected export must not create output directory"
    );

    let redacted = Command::new(bin_path())
        .args([
            "--config-dir",
            cfg.to_str().ok_or("non-utf8 cfg")?,
            "--node",
            "secret_node",
            "--harness",
            "opencode",
            "--json",
            "export",
            "--out",
            out_redact.to_str().ok_or("non-utf8 out_redact")?,
            "--redact-secrets",
        ])
        .env("AGENT_DOTS_STATE_DIR", &state_dir)
        .env("TEST_EXPORT_SECRET_TOKEN", secret_plaintext)
        .output()?;
    assert!(
        redacted.status.success(),
        "redacted export failed: {}",
        String::from_utf8_lossy(&redacted.stderr)
    );
    let report: ExportReport = serde_json::from_slice(&redacted.stdout)?;
    assert_eq!(report.redacted_secret_count, 1);

    let exported_json = fs::read_to_string(out_redact.join("opencode.json"))?;
    assert!(exported_json.contains("<redacted:secret://env/TEST_EXPORT_SECRET_TOKEN>"));
    assert!(!exported_json.contains(secret_plaintext));
    assert!(!state_dir.exists());

    Ok(())
}

#[test]
fn export_enforces_lint_gate_before_writing() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg");
    let state_dir = tmp.path().join("state");
    let out_dir = tmp.path().join("out");

    write_file(
        &cfg.join("public_leak.toml"),
        r#"
schema_version = 1
id = "public_leak"

[meta]
trust_zone = "repo-tracked"

[[instructions]]
id = "leak"
content = "See https://internal.corp.example/wiki for details."
"#,
    )?;

    let output = run_cli(
        &[
            "--config-dir",
            cfg.to_str().ok_or("non-utf8 cfg")?,
            "--node",
            "public_leak",
            "--private-url-pattern",
            "internal.corp.example",
            "export",
            "--out",
            out_dir.to_str().ok_or("non-utf8 out")?,
        ],
        &state_dir,
    )?;
    assert_eq!(
        output.status.code(),
        Some(5),
        "expected exit code 5 on lint failure, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !out_dir.exists(),
        "lint-failed export must not create output directory"
    );
    Ok(())
}

#[test]
fn json_flag_works_across_explain_diff_apply_and_export() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg");
    let target = tmp.path().join("target");
    let state = tmp.path().join("state");
    let export_dir = tmp.path().join("export");

    write_file(
        &cfg.join("base.toml"),
        r#"
schema_version = 1
id = "base"

[[instructions]]
id = "intro"
content = "Hello JSON CLI."
"#,
    )?;

    let cfg_s = cfg.to_str().ok_or("non-utf8 cfg")?;
    let target_s = target.to_str().ok_or("non-utf8 target")?;
    let export_s = export_dir.to_str().ok_or("non-utf8 export")?;

    // explain --json
    let explain = run_cli(
        &["--config-dir", cfg_s, "--node", "base", "--json", "explain"],
        &state,
    )?;
    assert!(explain.status.success());
    let explain_val: serde_json::Value = serde_json::from_slice(&explain.stdout)?;
    assert_eq!(explain_val["target_node"], "base");

    // diff --check --json (exit code 3 with pending changes)
    let diff = run_cli(
        &[
            "--config-dir",
            cfg_s,
            "--target-dir",
            target_s,
            "--node",
            "base",
            "--harness",
            "claude",
            "--json",
            "diff",
            "--check",
        ],
        &state,
    )?;
    assert_eq!(diff.status.code(), Some(3));
    let diff_report: DiffReport = serde_json::from_slice(&diff.stdout)?;
    assert!(diff_report.has_changes);

    // apply --json
    let apply = run_cli(
        &[
            "--config-dir",
            cfg_s,
            "--target-dir",
            target_s,
            "--node",
            "base",
            "--harness",
            "claude",
            "--json",
            "apply",
            "--no-hooks",
        ],
        &state,
    )?;
    assert!(apply.status.success());
    let apply_report: ApplyReport = serde_json::from_slice(&apply.stdout)?;
    assert!(!apply_report.created.is_empty());
    assert!(apply_report.generation_id.is_some());

    // export --json
    let export = run_cli(
        &[
            "--config-dir",
            cfg_s,
            "--node",
            "base",
            "--harness",
            "claude",
            "--json",
            "export",
            "--out",
            export_s,
        ],
        &state,
    )?;
    assert!(export.status.success());
    let export_report: ExportReport = serde_json::from_slice(&export.stdout)?;
    assert_eq!(export_report.target_node, "base");
    assert_eq!(export_report.files.len(), apply_report.created.len());

    Ok(())
}

#[test]
fn facade_dots_client_end_to_end_lifecycle() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg");
    let target = tmp.path().join("target");
    let state = tmp.path().join("state");
    let export_dir = tmp.path().join("export");

    write_file(
        &cfg.join("base.toml"),
        r#"
schema_version = 1
id = "base"

[[instructions]]
id = "rules"
heading = "Rules"
content = "Facade smoke test."
"#,
    )?;

    let client = DotsClient::new();
    let req = ResolveRequest::new(&cfg, "base");
    let sync_opts = SyncOptions {
        harness: Some("claude".to_owned()),
        scope: TargetScope::Project,
        ..SyncOptions::default()
    };

    // resolve + lint
    let resolved = client.resolve(&req)?;
    assert_eq!(resolved.target_node, "base");
    let lint_report = client.lint(&resolved, Some(&cfg), &[]);
    assert!(!lint_report.has_errors());

    // diff before apply
    let diff_before = client.diff(&req, &target, &state, &sync_opts)?;
    assert!(diff_before.has_changes);

    // apply
    let secret_registry = ResolverRegistry::with_defaults();
    let apply_report = client.apply(&req, &target, &state, &secret_registry, &sync_opts)?;
    let created_count = apply_report.created.len();
    assert!(created_count >= 1);
    let claude_md = target.join("CLAUDE.md");
    assert!(claude_md.exists());

    // diff clean after apply
    let diff_after = client.diff(&req, &target, &state, &sync_opts)?;
    assert!(!diff_after.has_changes);

    // rollback
    let rollback_report = client.rollback(&state, None, false, false)?;
    assert_eq!(rollback_report.removed.len(), created_count);
    assert!(!claude_md.exists());

    // export (separate fresh state dir untouched)
    let unused_state = tmp.path().join("unused-state");
    let export_opts = ExportOptions {
        out_dir: export_dir.clone(),
        redact_secrets: false,
        config_dir: Some(cfg.clone()),
        private_url_patterns: Vec::new(),
    };
    let export_report = client.export(&req, Some("claude"), TargetScope::Project, &export_opts)?;
    assert_eq!(export_report.files.len(), created_count);
    assert!(export_dir.join("CLAUDE.md").exists());
    assert!(!unused_state.exists());

    Ok(())
}
