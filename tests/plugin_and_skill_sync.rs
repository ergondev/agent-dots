use std::fs;

use agent_dots::adapter::TargetScope;
use agent_dots::engine::{EvalContext, Resolver};
use agent_dots::frontend::{FrontendError, FrontendRegistry};
use agent_dots::secrets::ResolverRegistry;
use agent_dots::sync::{
    FileSyncState, collect_planned_files_with_scope, execute_rollback, run_apply, run_diff,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(path: &std::path::Path, content: &[u8]) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &std::path::Path) -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[test]
fn recursive_skill_bundle_diff_apply_and_rollback() -> TestResult {
    let config_dir = TempDir::new()?;
    let target_dir = TempDir::new()?;
    let state_dir = TempDir::new()?;

    let skill_dir = config_dir.path().join("skills/deploy-check");
    write_file(
        &skill_dir.join("SKILL.md"),
        b"---\nname: deploy-check\n---\nCheck deploy readiness.\n",
    )?;
    let script_path = skill_dir.join("scripts/check.sh");
    write_file(&script_path, b"#!/usr/bin/env bash\necho ok\n")?;
    #[cfg(unix)]
    set_executable(&script_path)?;
    write_file(
        &skill_dir.join("references/checklist.md"),
        b"# Checklist\n- Tests green\n",
    )?;
    // `.git` contents must be skipped during recursive walk.
    write_file(&skill_dir.join(".git/config"), b"[core]\n")?;

    let manifest = r#"
schema_version = 1
id = "role/skill-test"

[[skills]]
name = "deploy-check"
source_dir = "skills/deploy-check"
"#;
    write_file(&config_dir.path().join("skill.toml"), manifest.as_bytes())?;

    let ir = Resolver::new().resolve_dir(
        config_dir.path(),
        "role/skill-test",
        &EvalContext::default(),
    )?;
    let planned = collect_planned_files_with_scope(
        &ir,
        target_dir.path(),
        Some("claude"),
        TargetScope::Project,
    )?;

    let skill_paths: Vec<_> = planned
        .iter()
        .filter_map(|p| p.path.strip_prefix(target_dir.path()).ok())
        .filter(|p| p.starts_with(".claude/skills/deploy-check"))
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(
        skill_paths,
        vec![
            ".claude/skills/deploy-check/SKILL.md",
            ".claude/skills/deploy-check/references/checklist.md",
            ".claude/skills/deploy-check/scripts/check.sh",
        ]
    );

    let diff = run_diff(&ir, &planned, state_dir.path(), Some(config_dir.path()))?;
    assert!(diff.has_changes);
    assert!(
        diff.entries
            .iter()
            .filter(|e| e.path.to_string_lossy().contains("deploy-check"))
            .all(|e| e.state == FileSyncState::NewFile)
    );

    let apply = run_apply(
        &ir,
        &planned,
        target_dir.path(),
        state_dir.path(),
        Some(config_dir.path()),
        &ResolverRegistry::new(),
        false,
        false,
    )?;
    let gen_id = apply.generation_id.ok_or("expected generation id")?;
    assert!(
        target_dir
            .path()
            .join(".claude/skills/deploy-check/SKILL.md")
            .exists()
    );
    assert!(
        target_dir
            .path()
            .join(".claude/skills/deploy-check/references/checklist.md")
            .exists()
    );
    let applied_script = target_dir
        .path()
        .join(".claude/skills/deploy-check/scripts/check.sh");
    assert!(applied_script.exists());
    assert!(
        !target_dir
            .path()
            .join(".claude/skills/deploy-check/.git/config")
            .exists()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&applied_script)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    let post_diff = run_diff(&ir, &planned, state_dir.path(), Some(config_dir.path()))?;
    assert!(!post_diff.has_changes);

    let rollback = execute_rollback(state_dir.path(), Some(&gen_id), false, false)?;
    assert!(!rollback.removed.is_empty());
    assert!(
        !target_dir
            .path()
            .join(".claude/skills/deploy-check/SKILL.md")
            .exists()
    );
    assert!(!applied_script.exists());
    assert!(
        !target_dir
            .path()
            .join(".claude/skills/deploy-check/references/checklist.md")
            .exists()
    );

    Ok(())
}

#[test]
fn claude_plugin_and_marketplace_projection() -> TestResult {
    let config_dir = TempDir::new()?;
    let target_dir = TempDir::new()?;
    let state_dir = TempDir::new()?;

    let plugin_dir = config_dir.path().join("plugins/my-kit");
    write_file(
        &plugin_dir.join(".claude-plugin/plugin.json"),
        b"{\n  \"name\": \"my-kit\"\n}\n",
    )?;
    write_file(
        &plugin_dir.join(".claude-plugin/marketplace.json"),
        b"{\n  \"plugins\": [\"my-kit\"]\n}\n",
    )?;
    write_file(
        &plugin_dir.join("commands/hello.md"),
        b"Say hello concisely.\n",
    )?;

    let manifest = r#"
schema_version = 1
id = "role/claude-plugin-test"

[[plugin_bundles]]
name = "my-kit"
source_dir = "plugins/my-kit"
"#;
    write_file(&config_dir.path().join("plugin.toml"), manifest.as_bytes())?;

    let ir = Resolver::new().resolve_dir(
        config_dir.path(),
        "role/claude-plugin-test",
        &EvalContext::default(),
    )?;
    let planned = collect_planned_files_with_scope(
        &ir,
        target_dir.path(),
        Some("claude"),
        TargetScope::Project,
    )?;

    let rel_paths: Vec<_> = planned
        .iter()
        .filter_map(|p| p.path.strip_prefix(target_dir.path()).ok())
        .filter(|p| p.starts_with(".claude/plugins/my-kit"))
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(
        rel_paths,
        vec![
            ".claude/plugins/my-kit/.claude-plugin/marketplace.json",
            ".claude/plugins/my-kit/.claude-plugin/plugin.json",
            ".claude/plugins/my-kit/commands/hello.md",
        ]
    );

    run_apply(
        &ir,
        &planned,
        target_dir.path(),
        state_dir.path(),
        Some(config_dir.path()),
        &ResolverRegistry::new(),
        false,
        false,
    )?;

    assert!(
        target_dir
            .path()
            .join(".claude/plugins/my-kit/.claude-plugin/plugin.json")
            .exists()
    );
    assert!(
        target_dir
            .path()
            .join(".claude/plugins/my-kit/.claude-plugin/marketplace.json")
            .exists()
    );
    assert!(
        target_dir
            .path()
            .join(".claude/plugins/my-kit/commands/hello.md")
            .exists()
    );

    Ok(())
}

#[test]
fn opencode_plugin_forces_copy_only_across_scopes() -> TestResult {
    let config_dir = TempDir::new()?;
    let target_dir = TempDir::new()?;

    let plugin_dir = config_dir.path().join("plugins/oc-helper");
    write_file(&plugin_dir.join("index.js"), b"export default {};\n")?;
    write_file(
        &plugin_dir.join("lib/util.js"),
        b"export const ok = true;\n",
    )?;

    let manifest = r#"
schema_version = 1
id = "role/opencode-plugin-test"

[[plugin_bundles]]
name = "oc-helper"
source_dir = "plugins/oc-helper"
copy_only = false
"#;
    write_file(&config_dir.path().join("oc.toml"), manifest.as_bytes())?;

    let ir = Resolver::new().resolve_dir(
        config_dir.path(),
        "role/opencode-plugin-test",
        &EvalContext::default(),
    )?;

    let project_planned = collect_planned_files_with_scope(
        &ir,
        target_dir.path(),
        Some("opencode"),
        TargetScope::Project,
    )?;
    let project_plugins: Vec<_> = project_planned
        .iter()
        .filter(|p| p.path.to_string_lossy().contains("oc-helper"))
        .collect();
    assert_eq!(project_plugins.len(), 2);
    assert!(project_plugins.iter().all(|p| !p.allow_symlink));
    assert!(
        project_plugins[0]
            .path
            .ends_with(".opencode/plugins/oc-helper/index.js")
    );

    let user_planned = collect_planned_files_with_scope(
        &ir,
        target_dir.path(),
        Some("opencode"),
        TargetScope::User,
    )?;
    let user_plugins: Vec<_> = user_planned
        .iter()
        .filter(|p| p.path.to_string_lossy().contains("oc-helper"))
        .collect();
    assert_eq!(user_plugins.len(), 2);
    assert!(user_plugins.iter().all(|p| !p.allow_symlink));
    assert!(
        user_plugins[0]
            .path
            .ends_with(".config/opencode/plugins/oc-helper/index.js")
    );

    Ok(())
}

#[test]
fn rejects_parent_traversal_in_bundle_source_dir() -> TestResult {
    let config_dir = TempDir::new()?;
    let manifest_path = config_dir.path().join("bad.toml");
    let manifest = r#"
schema_version = 1
id = "role/bad-traversal"

[[skills]]
name = "escape"
source_dir = "../outside"
"#;
    write_file(&manifest_path, manifest.as_bytes())?;

    let registry = FrontendRegistry::with_defaults();
    let err = registry
        .parse_file(&manifest_path)
        .err()
        .ok_or("expected traversal error")?;
    assert!(matches!(err, FrontendError::InvalidField { .. }));
    assert!(err.to_string().contains(".."));

    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_escaping_symlink_inside_bundle_source_dir() -> TestResult {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new()?;
    let config_dir = outer.path().join("repo");
    let secret_file = outer.path().join("secret.txt");
    write_file(&secret_file, b"TOP_SECRET")?;

    let skill_dir = config_dir.join("skills/symlinked");
    write_file(&skill_dir.join("SKILL.md"), b"ok\n")?;
    symlink(&secret_file, skill_dir.join("leak.txt"))?;

    let manifest_path = config_dir.join("symlink.toml");
    let manifest = r#"
schema_version = 1
id = "role/bad-symlink"

[[skills]]
name = "symlinked"
source_dir = "skills/symlinked"
"#;
    write_file(&manifest_path, manifest.as_bytes())?;

    let registry = FrontendRegistry::with_defaults();
    let err = registry
        .parse_file(&manifest_path)
        .err()
        .ok_or("expected escaping symlink error")?;
    assert!(matches!(err, FrontendError::InvalidField { .. }));
    assert!(err.to_string().contains("escapes"));

    Ok(())
}

#[test]
fn parses_bundles_in_toml_yaml_and_json_equivalently() -> TestResult {
    let dir = TempDir::new()?;
    let bundle_dir = dir.path().join("skills/fmt-skill");
    write_file(&bundle_dir.join("SKILL.md"), b"# fmt-skill\n")?;

    let toml_path = dir.path().join("node.toml");
    write_file(
        &toml_path,
        br#"
schema_version = 1
id = "role/fmt"

[[skills]]
name = "fmt-skill"
source_dir = "skills/fmt-skill"
copy_only = true
"#,
    )?;

    let yaml_path = dir.path().join("node.yaml");
    write_file(
        &yaml_path,
        br#"
schema_version: 1
id: role/fmt
skills:
  - name: fmt-skill
    source_dir: skills/fmt-skill
    copy_only: true
"#,
    )?;

    let json_path = dir.path().join("node.json");
    write_file(
        &json_path,
        br#"{
  "schema_version": 1,
  "id": "role/fmt",
  "skills": [
    {
      "name": "fmt-skill",
      "source_dir": "skills/fmt-skill",
      "copy_only": true
    }
  ]
}"#,
    )?;

    let registry = FrontendRegistry::with_defaults();
    let from_toml = registry.parse_file(&toml_path)?.without_spans();
    let from_yaml = registry.parse_file(&yaml_path)?.without_spans();
    let from_json = registry.parse_file(&json_path)?.without_spans();

    assert_eq!(from_toml, from_yaml);
    assert_eq!(from_toml, from_json);
    assert_eq!(from_toml.skills[0].files.len(), 1);
    assert_eq!(from_toml.skills[0].files[0].rel_path, "SKILL.md");

    Ok(())
}
