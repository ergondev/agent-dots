use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use agent_dots::adapter::{FileFormat, PlannedFile};
use agent_dots::cli::{Cli, execute};
use agent_dots::error::exit_code;
use agent_dots::ir::ResolvedConfig;
use agent_dots::secrets::{ResolverRegistry, SecretRef, SecretResolver};
use agent_dots::sync::{
    FileSyncState, StateDb, execute_rollback, list_generations, run_apply, run_diff,
};
use clap::Parser;
use tempfile::TempDir;

struct StaticSecretResolver {
    values: BTreeMap<String, String>,
}

impl SecretResolver for StaticSecretResolver {
    fn backend(&self) -> &'static str {
        "static"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> agent_dots::Result<String> {
        self.values.get(&secret_ref.key).cloned().ok_or_else(|| {
            agent_dots::Error::SecretResolution(format!("missing key {}", secret_ref.key))
        })
    }
}

fn minimal_ir(node: &str) -> ResolvedConfig {
    ResolvedConfig {
        target_node: node.to_owned(),
        eval_context: agent_dots::engine::EvalContext::default(),
        trust_zone: agent_dots::frontend::TrustZone::HostTrusted,
        settings: BTreeMap::new(),
        instructions: Vec::new(),
        permissions: agent_dots::ir::PermissionSet::default(),
        plugins: Vec::new(),
        plugin_bundles: BTreeMap::new(),
        skills: BTreeMap::new(),
        hooks: BTreeMap::new(),
        mcp_servers: BTreeMap::new(),
        dotfiles: BTreeMap::new(),
        package_hooks: Vec::new(),
        lint_policy: agent_dots::ir::LintPolicy::default(),
        provenance: agent_dots::ir::ProvenanceLog::default(),
    }
}

fn planned_file(path: PathBuf, content: &[u8], format: FileFormat) -> PlannedFile {
    PlannedFile {
        path,
        content: content.to_vec(),
        format,
        allow_symlink: false,
        warnings: Vec::new(),
    }
}

#[test]
fn end_to_end_diff_apply_drift_force_rollback()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let sandbox = TempDir::new()?;
    let target_dir = sandbox.path().join("home");
    let state_dir = sandbox.path().join("state");
    fs::create_dir_all(&target_dir)?;

    let ir = minimal_ir("role/test");
    let file_path = target_dir.join(".claude").join("settings.json");
    let planned_v1 = vec![planned_file(
        file_path.clone(),
        b"{\n  \"version\": 1\n}\n",
        FileFormat::Json,
    )];

    // 1. Initial diff detects a new file (has_changes = true).
    let diff1 = run_diff(&ir, &planned_v1, &state_dir, None)?;
    assert!(diff1.has_changes);
    assert!(!diff1.has_drift);
    assert_eq!(diff1.entries[0].state, FileSyncState::NewFile);

    // 2. Apply v1 creates the file and records state + generation.
    let registry = ResolverRegistry::with_defaults();
    let apply1 = run_apply(
        &ir,
        &planned_v1,
        &target_dir,
        &state_dir,
        None,
        &registry,
        false,
        false,
    )?;
    assert_eq!(apply1.created.len(), 1);
    assert!(apply1.generation_id.is_some());
    assert_eq!(fs::read_to_string(&file_path)?, "{\n  \"version\": 1\n}\n");

    // Verify no .bak files beside live target.
    for entry in fs::read_dir(target_dir.join(".claude"))? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".bak"), "unexpected backup file: {name}");
    }

    // 3. Diff after apply is clean.
    let diff2 = run_diff(&ir, &planned_v1, &state_dir, None)?;
    assert!(!diff2.has_changes);
    assert!(!diff2.has_drift);
    assert_eq!(diff2.entries[0].state, FileSyncState::Clean);

    // 4. External edit triggers local drift.
    fs::write(&file_path, b"{\n  \"version\": 999\n}\n")?;
    let diff3 = run_diff(&ir, &planned_v1, &state_dir, None)?;
    assert!(diff3.has_drift);
    assert_eq!(diff3.entries[0].state, FileSyncState::LocalDrift);

    // Unforced apply refuses to clobber drifted file (exit code 3).
    let Err(err) = run_apply(
        &ir,
        &planned_v1,
        &target_dir,
        &state_dir,
        None,
        &registry,
        false,
        false,
    ) else {
        return Err("expected drift error".into());
    };
    assert_eq!(err.exit_code(), exit_code::DRIFT_OR_CONFLICT);

    // 5. Force apply overwrites drift and snapshots the drifted pre-image.
    let apply2 = run_apply(
        &ir,
        &planned_v1,
        &target_dir,
        &state_dir,
        None,
        &registry,
        false,
        true,
    )?;
    assert_eq!(apply2.updated.len(), 1);
    assert_eq!(fs::read_to_string(&file_path)?, "{\n  \"version\": 1\n}\n");

    // Verify two generations and transactions.jsonl exist.
    let gens = list_generations(&state_dir)?;
    assert_eq!(gens.len(), 2);
    assert!(state_dir.join("transactions.jsonl").exists());

    // 6. Rollback restores the pre-image from apply2 (version 999).
    let rb = execute_rollback(&state_dir, apply2.generation_id.as_deref(), false, false)?;
    assert_eq!(rb.restored.len(), 1);
    assert_eq!(
        fs::read_to_string(&file_path)?,
        "{\n  \"version\": 999\n}\n"
    );

    // 7. Rolling back apply1 removes the newly created file (with --force since content changed).
    let rb1 = execute_rollback(&state_dir, apply1.generation_id.as_deref(), false, true)?;
    assert_eq!(rb1.removed.len(), 1);
    assert!(!file_path.exists());

    let state = StateDb::load(&state_dir)?;
    assert!(state.get(&file_path).is_none());
    Ok(())
}

#[test]
fn diff_redacts_secrets_and_apply_sets_0600_mode()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let sandbox = TempDir::new()?;
    let target_dir = sandbox.path().join("home");
    let state_dir = sandbox.path().join("state");
    fs::create_dir_all(&target_dir)?;

    let ir = minimal_ir("role/secrets");
    let file_path = target_dir.join("secret.json");
    let planned = vec![planned_file(
        file_path.clone(),
        b"{\"token\":\"secret://static/api_key\"}\n",
        FileFormat::Json,
    )];

    let mut registry = ResolverRegistry::new();
    let mut values = BTreeMap::new();
    values.insert("api_key".to_owned(), "super-secret-value-42".to_owned());
    registry.register(Box::new(StaticSecretResolver { values }));

    // Phase-1 diff must NEVER expose the resolved secret value.
    let diff = run_diff(&ir, &planned, &state_dir, None)?;
    let diff_text = diff.entries[0].diff.as_deref().unwrap_or("");
    assert!(diff_text.contains("<redacted:secret://static/api_key>"));
    assert!(!diff_text.contains("super-secret-value-42"));

    // Phase-2 apply resolves secret and sets mode 0600.
    run_apply(
        &ir,
        &planned,
        &target_dir,
        &state_dir,
        None,
        &registry,
        false,
        false,
    )?;

    let disk_content = fs::read_to_string(&file_path)?;
    assert!(disk_content.contains("super-secret-value-42"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&file_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    Ok(())
}

#[test]
fn lint_failure_aborts_apply_with_exit_code_5()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let sandbox = TempDir::new()?;
    let target_dir = sandbox.path().join("home");
    let state_dir = sandbox.path().join("state");
    fs::create_dir_all(&target_dir)?;

    let mut ir = minimal_ir("role/unsafe");
    ir.permissions.allow.push("Bash(git *)".to_owned());

    let file_path = target_dir.join("out.json");
    let planned = vec![planned_file(
        file_path.clone(),
        b"{\"ok\":true}\n",
        FileFormat::Json,
    )];

    let registry = ResolverRegistry::with_defaults();
    let Err(err) = run_apply(
        &ir,
        &planned,
        &target_dir,
        &state_dir,
        None,
        &registry,
        false,
        false,
    ) else {
        return Err("expected lint failure".into());
    };
    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);
    assert!(!file_path.exists());
    Ok(())
}

#[test]
fn cli_diff_apply_rollback_end_to_end() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let sandbox = TempDir::new()?;
    let config_dir = sandbox.path().join("config");
    let target_dir = sandbox.path().join("home");
    let state_dir = sandbox.path().join("state");
    fs::create_dir_all(&target_dir)?;

    let mut out = Vec::new();
    let init_cli = Cli::try_parse_from([
        "agent-dots",
        "init",
        &config_dir.to_string_lossy(),
        "--format",
        "toml",
    ])?;
    execute(init_cli, &mut out)?;

    // diff --check before apply exits with DRIFT_OR_CONFLICT (3).
    let mut diff_out = Vec::new();
    let diff_cli = Cli::try_parse_from([
        "agent-dots",
        "--config-dir",
        &config_dir.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--target-dir",
        &target_dir.to_string_lossy(),
        "--node",
        "role/task-worker",
        "--harness",
        "claude",
        "diff",
        "--check",
    ])?;
    let Err(diff_err) = execute(diff_cli, &mut diff_out) else {
        return Err("expected pending changes".into());
    };
    assert_eq!(diff_err.exit_code(), exit_code::DRIFT_OR_CONFLICT);

    // apply succeeds.
    let mut apply_out = Vec::new();
    let apply_cli = Cli::try_parse_from([
        "agent-dots",
        "--config-dir",
        &config_dir.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--target-dir",
        &target_dir.to_string_lossy(),
        "--node",
        "role/task-worker",
        "--harness",
        "claude",
        "apply",
    ])?;
    execute(apply_cli, &mut apply_out)?;

    // diff --check after apply succeeds (exit 0).
    let mut clean_diff_out = Vec::new();
    let clean_diff_cli = Cli::try_parse_from([
        "agent-dots",
        "--config-dir",
        &config_dir.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--target-dir",
        &target_dir.to_string_lossy(),
        "--node",
        "role/task-worker",
        "--harness",
        "claude",
        "diff",
        "--check",
    ])?;
    execute(clean_diff_cli, &mut clean_diff_out)?;

    // rollback succeeds.
    let mut rb_out = Vec::new();
    let rb_cli = Cli::try_parse_from([
        "agent-dots",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "rollback",
    ])?;
    execute(rb_cli, &mut rb_out)?;
    Ok(())
}
