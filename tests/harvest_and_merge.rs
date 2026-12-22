use std::fs;
use std::path::PathBuf;

use agent_dots::adapter::{FileFormat, PlannedFile};
use agent_dots::error::exit_code;
use agent_dots::sha256_hex;
use agent_dots::sync::{
    FileSyncState, HarvestStrategy, ManagedFileState, MergeOutcome, StateDb, merge_json_str,
    merge_lines, merge_toml_str, run_harvest,
};
use tempfile::TempDir;

#[test]
fn merge_lines_clean_non_overlapping() {
    let base = "alpha\nbeta\ngamma\ndelta\n";
    let upstream = "alpha\nBETA_UPSTREAM\ngamma\ndelta\n";
    let local = "alpha\nbeta\ngamma\nDELTA_LOCAL\n";

    let outcome = merge_lines(base, upstream, local);
    assert_eq!(
        outcome,
        MergeOutcome::Clean("alpha\nBETA_UPSTREAM\ngamma\nDELTA_LOCAL\n".to_owned())
    );
    assert!(outcome.is_clean());
    assert_eq!(outcome.conflict_count(), 0);
}

#[test]
fn merge_lines_reports_conflict_markers() {
    let base = "header\nmiddle\nfooter\n";
    let upstream = "header\nupstream-change\nfooter\n";
    let local = "header\nlocal-change\nfooter\n";

    let outcome = merge_lines(base, upstream, local);
    assert!(!outcome.is_clean());
    assert_eq!(outcome.conflict_count(), 1);
    let text = outcome.text();
    assert!(
        text.contains("<<<<<<< local\nlocal-change\n=======\nupstream-change\n>>>>>>> upstream")
    );
}

#[test]
fn merge_json_clean_and_conflict_paths() -> Result<(), Box<dyn std::error::Error>> {
    let base = r#"{"a": 1, "b": {"x": "old", "y": "same"}}"#;
    let upstream = r#"{"a": 2, "b": {"x": "old", "y": "same"}}"#;
    let local = r#"{"a": 1, "b": {"x": "new", "y": "same"}, "c": true}"#;

    let clean = merge_json_str(base, upstream, local)?;
    assert!(
        clean.is_clean(),
        "expected clean merge: {:?}",
        clean.conflict_paths
    );
    let parsed: serde_json::Value = serde_json::from_str(&clean.merged)?;
    assert_eq!(parsed["a"], 2);
    assert_eq!(parsed["b"]["x"], "new");
    assert_eq!(parsed["c"], true);

    let conflict_up = r#"{"a": 2, "b": {"x": "up", "y": "same"}}"#;
    let conflict = merge_json_str(base, conflict_up, local)?;
    assert!(!conflict.is_clean());
    assert_eq!(conflict.conflict_paths, vec!["b.x".to_owned()]);
    Ok(())
}

#[test]
fn merge_toml_clean_and_conflict_paths() -> Result<(), Box<dyn std::error::Error>> {
    let base = "[settings]\ntheme = \"dark\"\nfont_size = 12\n";
    let upstream = "[settings]\ntheme = \"light\"\nfont_size = 12\n";
    let local = "[settings]\ntheme = \"dark\"\nfont_size = 14\n";

    let clean = merge_toml_str(base, upstream, local)?;
    assert!(
        clean.is_clean(),
        "expected clean merge: {:?}",
        clean.conflict_paths
    );
    let parsed: toml::Value = toml::from_str(&clean.merged)?;
    assert_eq!(parsed["settings"]["theme"].as_str(), Some("light"));
    assert_eq!(parsed["settings"]["font_size"].as_integer(), Some(14));

    let conflict_up = "[settings]\ntheme = \"dark\"\nfont_size = 16\n";
    let conflict = merge_toml_str(base, conflict_up, local)?;
    assert!(!conflict.is_clean());
    assert_eq!(
        conflict.conflict_paths,
        vec!["settings.font_size".to_owned()]
    );
    Ok(())
}

fn setup_drifted_file(
    target_dir: &TempDir,
    state_dir: &TempDir,
    rel: &str,
    applied: &str,
    live: &str,
) -> Result<(PathBuf, PlannedFile), Box<dyn std::error::Error>> {
    let path = target_dir.path().join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, live)?;

    let mut db = StateDb::default();
    db.record(
        &path,
        ManagedFileState {
            last_applied_sha256: sha256_hex(applied.as_bytes()),
            mode: None,
            contains_secrets: false,
            generation_id: None,
        },
    );
    db.save(state_dir.path())?;

    let planned = PlannedFile {
        path: path.clone(),
        content: applied.as_bytes().to_vec(),
        format: FileFormat::Markdown,
        allow_symlink: false,
        warnings: Vec::new(),
    };
    Ok((path, planned))
}

#[test]
fn harvest_dry_run_and_write_overlay_toml() -> Result<(), Box<dyn std::error::Error>> {
    let target_dir = TempDir::new()?;
    let state_dir = TempDir::new()?;
    let overlay_dir = TempDir::new()?;

    let (_path, planned) = setup_drifted_file(
        &target_dir,
        &state_dir,
        ".claude/CLAUDE.md",
        "# Base\nOriginal line\n",
        "# Base\nLocal edit\n",
    )?;

    // Dry-run does not create an overlay file.
    let dry = run_harvest(
        "role/task-worker",
        std::slice::from_ref(&planned),
        target_dir.path(),
        state_dir.path(),
        HarvestStrategy::Merge,
        None,
    )?;
    assert!(dry.dry_run);
    assert_eq!(dry.entries.len(), 1);
    assert_eq!(dry.entries[0].state, FileSyncState::LocalDrift);
    assert!(dry.entries[0].harvested);
    assert!(dry.overlay_path.is_none());

    // Writing overlay produces a clean TOML manifest capturing the local edit.
    let overlay_path = overlay_dir.path().join("harvested.toml");
    let written = run_harvest(
        "role/task-worker",
        &[planned],
        target_dir.path(),
        state_dir.path(),
        HarvestStrategy::Merge,
        Some(&overlay_path),
    )?;
    assert!(!written.dry_run);
    assert_eq!(
        written.overlay_path.as_deref(),
        Some(overlay_path.as_path())
    );

    let content = fs::read_to_string(&overlay_path)?;
    assert!(content.contains("overlay/harvested-role/task-worker"));
    assert!(content.contains("Local edit"));
    Ok(())
}

#[test]
fn harvest_refuses_literal_secrets_with_exit_code_5() -> Result<(), Box<dyn std::error::Error>> {
    let target_dir = TempDir::new()?;
    let state_dir = TempDir::new()?;

    let (_path, planned) = setup_drifted_file(
        &target_dir,
        &state_dir,
        ".env.local",
        "API_TOKEN=secret://cloudwarden/api_token\n",
        "API_TOKEN=ghp_1234567890abcdef1234\n",
    )?;

    let err = match run_harvest(
        "role/task-worker",
        &[planned],
        target_dir.path(),
        state_dir.path(),
        HarvestStrategy::Merge,
        None,
    ) {
        Ok(_) => return Err("expected harvest to reject literal secret".into()),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);
    Ok(())
}
