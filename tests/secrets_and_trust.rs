#![allow(clippy::expect_used)]

use std::fs;
use std::os::unix::fs::symlink;

use agent_dots::exit_code;
use agent_dots::frontend::TrustZone;
use agent_dots::secrets::trust::{
    SECRET_FILE_MODE, requires_secret_mode, validate_no_symlink_escape, validate_overlay_boundary,
    validate_secret_mode,
};
use agent_dots::secrets::{
    AllowedCommand, CommandSecretResolver, EnvSecretResolver, ResolverRegistry, SecretRef,
    extract_refs_from_json, extract_refs_from_str, extract_refs_from_toml, redact_for_diff,
    resolve_for_apply,
};
use tempfile::TempDir;

#[test]
fn parses_secret_ref_with_optional_field_and_segments() {
    let simple = SecretRef::parse("secret://env/MOMENTO_TOKEN").expect("valid ref");
    assert_eq!(simple.backend, "env");
    assert_eq!(simple.key, "MOMENTO_TOKEN");
    assert_eq!(simple.field, None);
    assert_eq!(
        simple.redacted_placeholder(),
        "<redacted:secret://env/MOMENTO_TOKEN>"
    );

    let nested =
        SecretRef::parse("secret://cloudwarden/org/app/token?field=api_key").expect("valid ref");
    assert_eq!(nested.backend, "cloudwarden");
    assert_eq!(nested.key, "org/app/token");
    assert_eq!(nested.field.as_deref(), Some("api_key"));
}

#[test]
fn rejects_invalid_secret_refs() {
    assert!(SecretRef::parse("env/NO_SCHEME").is_err());
    assert!(SecretRef::parse("secret://env").is_err());
    assert!(SecretRef::parse("secret:///missing_backend").is_err());
    assert!(SecretRef::parse("secret://env/").is_err());
    assert!(SecretRef::parse("secret://env/KEY?unknown=1").is_err());
    assert!(SecretRef::parse("secret://env/KEY?field=").is_err());
}

#[test]
fn extracts_refs_from_strings_json_and_toml() {
    let refs = extract_refs_from_str(
        r#"token = "secret://env/API_KEY", db = "secret://cmd/cw/db_pass?field=password""#,
    )
    .expect("extract from str");
    assert_eq!(refs.len(), 2);
    assert_eq!(refs[0].backend, "env");
    assert_eq!(refs[1].backend, "cmd");
    assert_eq!(refs[1].field.as_deref(), Some("password"));

    let json_val: serde_json::Value = serde_json::json!({
        "env": {
            "A": "secret://env/A_VAL",
            "list": ["plain", "secret://cloudwarden/b_val"]
        }
    });
    let json_refs = extract_refs_from_json(&json_val).expect("extract from json");
    assert_eq!(json_refs.len(), 2);

    let toml_val: toml::Value = toml::from_str(
        r#"
        [mcp]
        token = "secret://env/MCP_TOKEN"
        "#,
    )
    .expect("valid toml");
    let toml_refs = extract_refs_from_toml(&toml_val).expect("extract from toml");
    assert_eq!(toml_refs.len(), 1);
    assert_eq!(toml_refs[0].key, "MCP_TOKEN");
}

#[test]
fn env_resolver_reads_set_var_and_redacts_missing() {
    let resolver = EnvSecretResolver::new();
    let mut reg = ResolverRegistry::new();
    reg.register(Box::new(resolver));

    // Use PATH which is always set in the test environment (avoids unsafe set_var).
    let ok_ref = SecretRef::parse("secret://env/PATH").expect("valid ref");
    assert!(!reg.resolve(&ok_ref).expect("env resolves").is_empty());

    let missing_ref =
        SecretRef::parse("secret://env/AGENT_DOTS_MISSING_SECRET_XYZ").expect("valid ref");
    let err = reg.resolve(&missing_ref).expect_err("should fail");
    assert_eq!(err.exit_code(), exit_code::SECRET_RESOLUTION);
    assert!(err.to_string().contains("<redacted:secret://env/"));
}

#[test]
fn command_resolver_uses_allowlist_only() {
    let mut cmd_resolver = CommandSecretResolver::new();
    cmd_resolver.register(
        "echo-mock",
        AllowedCommand {
            program: "/bin/echo".to_string(),
            args: vec!["{key}:{field}".to_string()],
        },
    );

    let mut reg = ResolverRegistry::new();
    reg.register(Box::new(cmd_resolver));

    let ok_ref =
        SecretRef::parse("secret://cmd/echo-mock/my_key?field=token").expect("valid cmd ref");
    let resolved = reg.resolve(&ok_ref).expect("allowlisted command resolves");
    assert_eq!(resolved, "my_key:token");

    let denied_ref = SecretRef::parse("secret://cmd/unlisted/my_key").expect("valid ref");
    let err = reg
        .resolve(&denied_ref)
        .expect_err("unlisted command must fail");
    assert_eq!(err.exit_code(), exit_code::SECRET_RESOLUTION);
}

#[test]
fn two_phase_diff_and_apply_redact_values() {
    let mut cmd_resolver = CommandSecretResolver::new();
    cmd_resolver.register(
        "echo-mock",
        AllowedCommand {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "printf '%s' 'plaintext-never-leak-me'".to_string(),
            ],
        },
    );
    let mut reg = ResolverRegistry::new();
    reg.register(Box::new(cmd_resolver));

    let template = r#"TOKEN="secret://cmd/echo-mock/api_token""#;

    // Phase 1: diff stays opaque and redacted.
    let diff_view = redact_for_diff(template).expect("redact for diff");
    assert!(!diff_view.contains("plaintext-never-leak-me"));
    assert!(diff_view.contains("<redacted:secret://cmd/echo-mock/api_token>"));

    // Phase 2: apply resolves value, but Debug and Display redact it.
    let resolved = resolve_for_apply(template, &reg).expect("resolve for apply");
    assert!(resolved.contains_secrets());
    assert_eq!(resolved.as_bytes(), br#"TOKEN="plaintext-never-leak-me""#);

    let debug_str = format!("{resolved:?}");
    let display_str = format!("{resolved}");
    assert!(!debug_str.contains("plaintext-never-leak-me"));
    assert!(!display_str.contains("plaintext-never-leak-me"));
    assert!(debug_str.contains("<redacted>"));
    assert!(display_str.contains("redacted"));
}

#[test]
fn enforces_secret_file_mode_0600() {
    assert_eq!(
        requires_secret_mode(true, Some(0o644)),
        Some(SECRET_FILE_MODE)
    );
    assert_eq!(requires_secret_mode(false, Some(0o644)), Some(0o644));

    let path = std::path::Path::new("/tmp/secret.json");
    assert!(validate_secret_mode(path, 0o600, true).is_ok());
    let err = validate_secret_mode(path, 0o644, true).expect_err("0644 must fail for secrets");
    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);
    assert!(validate_secret_mode(path, 0o644, false).is_ok());
}

#[test]
fn rejects_symlink_escapes_and_allows_safe_targets() {
    let root = TempDir::new().expect("temp root");
    let outside = TempDir::new().expect("temp outside");

    let safe_dir = root.path().join("safe");
    fs::create_dir_all(&safe_dir).expect("create safe dir");
    let safe_target = safe_dir.join("config.json");
    assert!(validate_no_symlink_escape(root.path(), &safe_target).is_ok());

    let escape_link = root.path().join("escape");
    symlink(outside.path(), &escape_link).expect("create symlink");
    let escaping_target = escape_link.join("config.json");
    let err = validate_no_symlink_escape(root.path(), &escaping_target)
        .expect_err("symlink escape must fail");
    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);

    let traversal_err = validate_no_symlink_escape(root.path(), std::path::Path::new("../out"))
        .expect_err("parent traversal must fail");
    assert_eq!(traversal_err.exit_code(), exit_code::POLICY_VIOLATION);

    let direct_link = root.path().join("direct.json");
    symlink(outside.path().join("real.json"), &direct_link).expect("create direct symlink");
    let direct_err =
        validate_no_symlink_escape(root.path(), &direct_link).expect_err("direct symlink fails");
    assert_eq!(direct_err.exit_code(), exit_code::POLICY_VIOLATION);
}

#[test]
fn rejects_private_overlay_into_repo_tracked_target() {
    assert!(validate_overlay_boundary(true, TrustZone::HostTrusted, "settings.json").is_ok());
    assert!(validate_overlay_boundary(true, TrustZone::PodWritable, "settings.json").is_ok());
    assert!(validate_overlay_boundary(false, TrustZone::RepoTracked, "README.md").is_ok());

    let err = validate_overlay_boundary(true, TrustZone::RepoTracked, "public.toml")
        .expect_err("private overlay into repo-tracked must fail");
    assert_eq!(err.exit_code(), exit_code::POLICY_VIOLATION);
}
