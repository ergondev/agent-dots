use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use agent_dots::adapter::{TargetScope, render_markdown, scope_target_path};
use agent_dots::ir::InstructionSection;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

fn section(id: &str, heading: Option<&str>, content: &str) -> InstructionSection {
    InstructionSection {
        id: id.to_owned(),
        heading: heading.map(str::to_owned),
        content: content.to_owned(),
    }
}

#[test]
fn heading_already_prefixed_with_hash_is_emitted_verbatim() {
    let md = render_markdown(&[section("s1", Some("## Title"), "Body text.")]);
    assert_eq!(md, "## Title\n\nBody text.\n");
    assert!(!md.contains("## ##"));
}

#[test]
fn plain_heading_gets_h2_prefix() {
    let md = render_markdown(&[section("s1", Some("Title"), "Body text.")]);
    assert_eq!(md, "## Title\n\nBody text.\n");
}

#[test]
fn omitted_or_empty_heading_emits_only_content() {
    let omitted = render_markdown(&[section("s1", None, "Raw content.")]);
    assert_eq!(omitted, "Raw content.\n");

    let empty = render_markdown(&[section("s2", Some("   "), "Raw content.")]);
    assert_eq!(empty, "Raw content.\n");
}

#[test]
fn scope_target_path_remaps_user_scope_only() {
    let cases = [
        ("claude", "CLAUDE.md", ".claude/CLAUDE.md"),
        ("claude", ".claude/settings.json", ".claude/settings.json"),
        ("codex", "AGENTS.md", ".codex/AGENTS.md"),
        ("codex", "config.toml", ".codex/config.toml"),
        ("codex", "hooks.json", ".codex/hooks.json"),
        ("gemini", "GEMINI.md", ".gemini/GEMINI.md"),
        ("gemini", ".gemini/settings.json", ".gemini/settings.json"),
        ("opencode", "AGENTS.md", ".config/opencode/AGENTS.md"),
        (
            "opencode",
            "opencode.json",
            ".config/opencode/opencode.json",
        ),
        ("kimi", "AGENTS.md", ".kimi/AGENTS.md"),
        ("kimi", ".kimi/config.toml", ".kimi/config.toml"),
        ("crush", "CRUSH.md", ".crush/CRUSH.md"),
        ("crush", ".crush.json", ".crush/.crush.json"),
        (
            "antigravity",
            ".antigravity/rules.md",
            ".antigravity/rules.md",
        ),
        ("grok", ".grok/GROK.md", ".grok/GROK.md"),
        ("pi", ".pi/AGENTS.md", ".pi/AGENTS.md"),
        ("zcode", ".zcode/instructions.md", ".zcode/instructions.md"),
    ];

    for (harness, project_rel, user_rel) in cases {
        let p = PathBuf::from(project_rel);
        assert_eq!(
            scope_target_path(harness, &p, TargetScope::Project),
            PathBuf::from(project_rel)
        );
        assert_eq!(
            scope_target_path(harness, &p, TargetScope::User),
            PathBuf::from(user_rel)
        );
    }
}

fn write_test_manifest(dir: &TempDir) -> TestResult {
    let manifest = r###"
schema_version = 1
id = "phase0-test"

[[instructions]]
id = "prefixed"
heading = "## Already Prefixed"
content = "First body."

[[instructions]]
id = "plain"
heading = "Plain Heading"
content = "Second body."

[[instructions]]
id = "empty"
heading = ""
content = "Third body."
"###;
    let path = dir.path().join("phase0-test.toml");
    fs::write(path, manifest)?;
    Ok(())
}

fn run_apply_with_scope(
    scope: &str,
    config: &TempDir,
    state: &TempDir,
    target: &TempDir,
) -> TestResult {
    let status = Command::new(env!("CARGO_BIN_EXE_agent-dots"))
        .args([
            "--config-dir",
            config.path().to_str().ok_or("non-utf8 config path")?,
            "--state-dir",
            state.path().to_str().ok_or("non-utf8 state path")?,
            "--target-dir",
            target.path().to_str().ok_or("non-utf8 target path")?,
            "--node",
            "phase0-test",
            "apply",
            "--scope",
            scope,
            "--no-hooks",
        ])
        .status()?;
    assert!(status.success(), "agent-dots apply failed with {status}");
    Ok(())
}

#[test]
fn cli_apply_project_scope_writes_root_files() -> TestResult {
    let config = TempDir::new()?;
    let state = TempDir::new()?;
    let target = TempDir::new()?;
    write_test_manifest(&config)?;

    run_apply_with_scope("project", &config, &state, &target)?;

    for name in ["CLAUDE.md", "AGENTS.md", "GEMINI.md"] {
        let content = fs::read_to_string(target.path().join(name))?;
        assert!(content.contains("## Already Prefixed\n\nFirst body.\n"));
        assert!(!content.contains("## ##"));
        assert!(content.contains("## Plain Heading\n\nSecond body.\n"));
        assert!(content.contains("Third body.\n"));
    }
    Ok(())
}

#[test]
fn cli_apply_user_scope_writes_home_subdirs() -> TestResult {
    let config = TempDir::new()?;
    let state = TempDir::new()?;
    let target = TempDir::new()?;
    write_test_manifest(&config)?;

    run_apply_with_scope("user", &config, &state, &target)?;

    for rel in [".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"] {
        let content = fs::read_to_string(target.path().join(rel))?;
        assert!(content.contains("## Already Prefixed\n\nFirst body.\n"));
        assert!(!content.contains("## ##"));
        assert!(content.contains("## Plain Heading\n\nSecond body.\n"));
        assert!(content.contains("Third body.\n"));
    }
    assert!(!target.path().join("CLAUDE.md").exists());
    assert!(!target.path().join("AGENTS.md").exists());
    assert!(!target.path().join("GEMINI.md").exists());
    Ok(())
}
