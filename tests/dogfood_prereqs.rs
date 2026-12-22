use std::fs;
use std::os::unix::fs::PermissionsExt;

use agent_dots::engine::{EvalContext, ResolutionError, Resolver};
use agent_dots::error::exit_code;
use agent_dots::frontend::FrontendRegistry;
use agent_dots::secrets::ResolverRegistry;
use agent_dots::sync::{
    collect_planned_files, execute_rollback, run_apply_with_patterns, run_diff_with_patterns,
};
use clap::Parser;
use tempfile::TempDir;

#[test]
fn overlay_dirs_merge_and_reject_public_extending_private() -> Result<(), Box<dyn std::error::Error>>
{
    let base = TempDir::new()?;
    let overlay = TempDir::new()?;

    fs::write(
        base.path().join("base.toml"),
        r#"
schema_version = 1
id = "base/public"

[meta]
trust_zone = "repo-tracked"

[settings.greeting]
value = "hello"
"#,
    )?;

    fs::write(
        overlay.path().join("private.toml"),
        r#"
schema_version = 1
id = "host/private"
extends = ["base/public"]

[meta]
trust_zone = "host-trusted"

[settings.greeting]
value = "hello-private"
"#,
    )?;

    let resolver = Resolver::new();
    let ctx = EvalContext::default();
    let resolved = resolver.resolve_dirs(
        base.path(),
        &[overlay.path().to_path_buf()],
        "host/private",
        &ctx,
    )?;
    assert_eq!(resolved.target_node, "host/private");

    // Now test the forbidden direction: repo-tracked extending host-trusted.
    let bad_public = TempDir::new()?;
    fs::write(
        bad_public.path().join("bad.toml"),
        r#"
schema_version = 1
id = "public/bad"
extends = ["host/private"]

[meta]
trust_zone = "repo-tracked"
"#,
    )?;

    let err = match resolver.resolve_dirs(
        base.path(),
        &[
            overlay.path().to_path_buf(),
            bad_public.path().to_path_buf(),
        ],
        "public/bad",
        &ctx,
    ) {
        Ok(cfg) => panic!("public node extending private node must fail, got {cfg:?}"),
        Err(err) => err,
    };
    assert!(matches!(err, ResolutionError::TrustZoneViolation { .. }));

    // Verify CLI parses repeatable --overlay-dir flags.
    let cli = agent_dots::cli::Cli::try_parse_from([
        "agent-dots",
        "--config-dir",
        base.path().to_str().unwrap_or("."),
        "--overlay-dir",
        overlay.path().to_str().unwrap_or("."),
        "--overlay-dir",
        bad_public.path().to_str().unwrap_or("."),
        "--node",
        "host/private",
        "explain",
    ])?;
    assert_eq!(cli.global.overlay_dirs.len(), 2);

    Ok(())
}

#[test]
fn external_file_refs_load_and_reject_traversal() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    fs::create_dir_all(dir.path().join("files"))?;
    fs::write(dir.path().join("files/instr.md"), "External instruction.\n")?;
    fs::write(dir.path().join("files/dot.conf"), "key=value\n")?;

    let valid_path = dir.path().join("node.toml");
    fs::write(
        &valid_path,
        r#"
schema_version = 1
id = "ext/ok"

[[instructions]]
id = "main"
heading = "Rules"
content_file = "files/instr.md"

[dotfiles.app]
target = ".config/app.conf"
mode = "0600"
source_path = "files/dot.conf"
"#,
    )?;

    let registry = FrontendRegistry::with_defaults();
    let parsed = registry.parse_file(&valid_path)?;
    assert_eq!(
        parsed.instructions[0].content.as_deref(),
        Some("External instruction.\n")
    );
    match parsed.dotfiles.get("app") {
        Some(agent_dots::frontend::RawEntry::Live(dot)) => {
            assert_eq!(dot.content.as_deref(), Some("key=value\n"));
        }
        other => panic!("unexpected dotfile entry: {other:?}"),
    }

    // Reject path traversal.
    let traversal_path = dir.path().join("traversal.toml");
    fs::write(
        &traversal_path,
        r#"
schema_version = 1
id = "ext/bad"

[[instructions]]
id = "main"
content_file = "../escape.md"
"#,
    )?;
    assert!(registry.parse_file(&traversal_path).is_err());

    // Reject setting both content and source_path.
    let both_path = dir.path().join("both.toml");
    fs::write(
        &both_path,
        r#"
schema_version = 1
id = "ext/both"

[dotfiles.dup]
target = ".config/dup.conf"
content = "inline"
source_path = "files/dot.conf"
"#,
    )?;
    assert!(registry.parse_file(&both_path).is_err());

    // Reject setting neither content nor source_path.
    let neither_path = dir.path().join("neither.toml");
    fs::write(
        &neither_path,
        r#"
schema_version = 1
id = "ext/neither"

[dotfiles.empty]
target = ".config/empty.conf"
"#,
    )?;
    assert!(registry.parse_file(&neither_path).is_err());

    Ok(())
}

#[test]
fn generic_dotfile_diff_apply_mode_and_rollback() -> Result<(), Box<dyn std::error::Error>> {
    let config_dir = TempDir::new()?;
    let target_dir = TempDir::new()?;
    let state_dir = TempDir::new()?;

    fs::write(
        config_dir.path().join("base.toml"),
        r#"
schema_version = 1
id = "dot/test"

[dotfiles.secret_cfg]
target = ".config/mytool/config.ini"
mode = "0600"
content = "token=placeholder\n"
"#,
    )?;

    let resolver = Resolver::new();
    let ctx = EvalContext::default();
    let resolved = resolver.resolve_dir(config_dir.path(), "dot/test", &ctx)?;
    let planned = collect_planned_files(&resolved, target_dir.path(), Some("claude"))?;

    let diff = run_diff_with_patterns(
        &resolved,
        &planned,
        state_dir.path(),
        Some(config_dir.path()),
        &[],
    )?;
    assert!(diff.has_changes);

    let secret_registry = ResolverRegistry::with_defaults();
    let applied = run_apply_with_patterns(
        &resolved,
        &planned,
        target_dir.path(),
        state_dir.path(),
        Some(config_dir.path()),
        &secret_registry,
        false,
        false,
        &[],
    )?;
    assert!(applied.generation_id.is_some());

    let out_file = target_dir.path().join(".config/mytool/config.ini");
    assert_eq!(fs::read_to_string(&out_file)?, "token=placeholder\n");
    let mode = fs::metadata(&out_file)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let rb = execute_rollback(state_dir.path(), None, false, false)?;
    assert_eq!(rb.removed.len(), applied.created.len());
    assert!(!out_file.exists());

    Ok(())
}

#[test]
fn disallowed_private_urls_fail_lint_with_exit_code_5() -> Result<(), Box<dyn std::error::Error>> {
    let config_dir = TempDir::new()?;
    let target_dir = TempDir::new()?;
    let state_dir = TempDir::new()?;

    fs::write(
        config_dir.path().join("public.toml"),
        r#"
schema_version = 1
id = "pub/leak"

[meta]
trust_zone = "repo-tracked"

[settings.visibility]
value = "public"

[[instructions]]
id = "leak"
content = "See https://internal.example.invalid/dashboard for details."
"#,
    )?;

    let resolver = Resolver::new();
    let ctx = EvalContext::default();
    let resolved = resolver.resolve_dir(config_dir.path(), "pub/leak", &ctx)?;
    let planned = collect_planned_files(&resolved, target_dir.path(), Some("claude"))?;

    let err = match run_diff_with_patterns(
        &resolved,
        &planned,
        state_dir.path(),
        Some(config_dir.path()),
        &["internal.example.invalid".to_owned()],
    ) {
        Ok(report) => {
            panic!("public node with disallowed private URL must fail lint, got {report:?}")
        }
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);

    Ok(())
}
