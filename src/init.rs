use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::Serialize;
use tempfile::NamedTempFile;

use crate::error::{Error, Result};
use crate::sha256_hex;

/// Supported authoring formats for manifest scaffolding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ManifestFormat {
    Toml,
    Yaml,
    Json,
}

impl ManifestFormat {
    /// File extension (without leading dot) for this format.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Json => "json",
        }
    }
}

/// A single file created by `agent-dots init`.
#[derive(Debug, Clone, Serialize)]
pub struct ScaffoldedFile {
    pub path: PathBuf,
    pub sha256: String,
}

/// Summary returned after scaffolding a starter hierarchy.
#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    pub root: PathBuf,
    pub format: ManifestFormat,
    pub files: Vec<ScaffoldedFile>,
}

struct TemplateFile {
    relative_path: String,
    contents: &'static str,
}

fn starter_templates(format: ManifestFormat) -> Vec<TemplateFile> {
    let ext = format.extension();
    match format {
        ManifestFormat::Toml => vec![
            TemplateFile {
                relative_path: format!("nodes/base/default.{ext}"),
                contents: BASE_TOML,
            },
            TemplateFile {
                relative_path: format!("nodes/users/default.{ext}"),
                contents: USER_TOML,
            },
            TemplateFile {
                relative_path: format!("nodes/roles/task-worker.{ext}"),
                contents: ROLE_TOML,
            },
        ],
        ManifestFormat::Yaml => vec![
            TemplateFile {
                relative_path: format!("nodes/base/default.{ext}"),
                contents: BASE_YAML,
            },
            TemplateFile {
                relative_path: format!("nodes/users/default.{ext}"),
                contents: USER_YAML,
            },
            TemplateFile {
                relative_path: format!("nodes/roles/task-worker.{ext}"),
                contents: ROLE_YAML,
            },
        ],
        ManifestFormat::Json => vec![
            TemplateFile {
                relative_path: format!("nodes/base/default.{ext}"),
                contents: BASE_JSON,
            },
            TemplateFile {
                relative_path: format!("nodes/users/default.{ext}"),
                contents: USER_JSON,
            },
            TemplateFile {
                relative_path: format!("nodes/roles/task-worker.{ext}"),
                contents: ROLE_JSON,
            },
        ],
    }
}

/// Scaffold a starter `agent-dots` hierarchy (`base`, `user`, `role`) under `root`.
///
/// Fails before writing any files if any target file already exists and `force` is `false`.
pub fn scaffold(root: &Path, format: ManifestFormat, force: bool) -> Result<InitReport> {
    let templates = starter_templates(format);

    if !force {
        for template in &templates {
            let target = root.join(&template.relative_path);
            if target.exists() {
                return Err(Error::AlreadyExists { path: target });
            }
        }
    }

    let mut created = Vec::with_capacity(templates.len());
    for template in &templates {
        let target = root.join(&template.relative_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| Error::Io {
                path: parent.to_path_buf(),
                source,
            })?;
            write_atomic(parent, &target, template.contents.as_bytes())?;
        }
        created.push(ScaffoldedFile {
            path: target,
            sha256: sha256_hex(template.contents.as_bytes()),
        });
    }

    Ok(InitReport {
        root: root.to_path_buf(),
        format,
        files: created,
    })
}

fn write_atomic(parent: &Path, target: &Path, bytes: &[u8]) -> Result<()> {
    let mut temp = NamedTempFile::new_in(parent).map_err(|source| Error::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    temp.write_all(bytes).map_err(|source| Error::Io {
        path: target.to_path_buf(),
        source,
    })?;
    temp.as_file().sync_all().map_err(|source| Error::Io {
        path: target.to_path_buf(),
        source,
    })?;
    temp.persist(target).map_err(|err| Error::Io {
        path: target.to_path_buf(),
        source: err.error,
    })?;
    Ok(())
}

const BASE_TOML: &str = r#"schema_version = 1
id = "base/default"

[meta]
trust_zone = "repo-tracked"

[settings.max_context_bytes]
value = 16000
priority = "default"

[permissions.allow]
op = "append"
priority = "default"
items = ["Read", "Grep"]

[permissions.deny]
op = "prepend"
priority = "force"
items = ["Bash(rm -rf *)"]
"#;

const USER_TOML: &str = r#"schema_version = 1
id = "user/default"
extends = ["base/default"]

[meta]
trust_zone = "host-trusted"

[settings.default_shell]
value = "/bin/zsh"
priority = "normal"

[[overlays]]
when = { os = ["macos"], env = ["host"] }
[overlays.dotfiles.zshrc_local]
target = "~/.zshrc.local"
mode = "0644"
op = "replace"
content = "export PATH=\"/opt/homebrew/bin:$PATH\"\n"
"#;

const ROLE_TOML: &str = r#"schema_version = 1
id = "role/task-worker"
extends = ["user/default"]

[selectors]
role = ["task-worker"]
os = ["linux", "macos"]
env = ["host", "pod"]

[meta]
trust_zone = "pod-writable"

[permissions.allow]
op = "append"
priority = "normal"
items = ["Bash(cargo test *)"]

[mcp_servers.example]
command = "example-mcp"
args = ["--readonly"]
priority = "normal"

[mcp_servers.example.env]
EXAMPLE_TOKEN = "secret://env/EXAMPLE_TOKEN"
"#;

const BASE_YAML: &str = r#"schema_version: 1
id: base/default

meta:
  trust_zone: repo-tracked

settings:
  max_context_bytes:
    value: 16000
    priority: default

permissions:
  allow:
    op: append
    priority: default
    items:
      - Read
      - Grep
  deny:
    op: prepend
    priority: force
    items:
      - "Bash(rm -rf *)"
"#;

const USER_YAML: &str = r#"schema_version: 1
id: user/default
extends:
  - base/default

meta:
  trust_zone: host-trusted

settings:
  default_shell:
    value: /bin/zsh
    priority: normal

overlays:
  - when:
      os: [macos]
      env: [host]
    dotfiles:
      zshrc_local:
        target: ~/.zshrc.local
        mode: "0644"
        op: replace
        content: |
          export PATH="/opt/homebrew/bin:$PATH"
"#;

const ROLE_YAML: &str = r#"schema_version: 1
id: role/task-worker
extends:
  - user/default

selectors:
  role: [task-worker]
  os: [linux, macos]
  env: [host, pod]

meta:
  trust_zone: pod-writable

permissions:
  allow:
    op: append
    priority: normal
    items:
      - "Bash(cargo test *)"

mcp_servers:
  example:
    command: example-mcp
    args: ["--readonly"]
    priority: normal
    env:
      EXAMPLE_TOKEN: "secret://env/EXAMPLE_TOKEN"
"#;

const BASE_JSON: &str = r#"{
  "schema_version": 1,
  "id": "base/default",
  "meta": {
    "trust_zone": "repo-tracked"
  },
  "settings": {
    "max_context_bytes": {
      "value": 16000,
      "priority": "default"
    }
  },
  "permissions": {
    "allow": {
      "op": "append",
      "priority": "default",
      "items": ["Read", "Grep"]
    },
    "deny": {
      "op": "prepend",
      "priority": "force",
      "items": ["Bash(rm -rf *)"]
    }
  }
}
"#;

const USER_JSON: &str = r#"{
  "schema_version": 1,
  "id": "user/default",
  "extends": ["base/default"],
  "meta": {
    "trust_zone": "host-trusted"
  },
  "settings": {
    "default_shell": {
      "value": "/bin/zsh",
      "priority": "normal"
    }
  },
  "overlays": [
    {
      "when": {
        "os": ["macos"],
        "env": ["host"]
      },
      "dotfiles": {
        "zshrc_local": {
          "target": "~/.zshrc.local",
          "mode": "0644",
          "op": "replace",
          "content": "export PATH=\"/opt/homebrew/bin:$PATH\"\n"
        }
      }
    }
  ]
}
"#;

const ROLE_JSON: &str = r#"{
  "schema_version": 1,
  "id": "role/task-worker",
  "extends": ["user/default"],
  "selectors": {
    "role": ["task-worker"],
    "os": ["linux", "macos"],
    "env": ["host", "pod"]
  },
  "meta": {
    "trust_zone": "pod-writable"
  },
  "permissions": {
    "allow": {
      "op": "append",
      "priority": "normal",
      "items": ["Bash(cargo test *)"]
    }
  },
  "mcp_servers": {
    "example": {
      "command": "example-mcp",
      "args": ["--readonly"],
      "priority": "normal",
      "env": {
        "EXAMPLE_TOKEN": "secret://env/EXAMPLE_TOKEN"
      }
    }
  }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scaffold_toml_creates_hierarchy() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let report = scaffold(dir.path(), ManifestFormat::Toml, false)?;

        assert_eq!(report.format, ManifestFormat::Toml);
        assert_eq!(report.files.len(), 3);
        for file in &report.files {
            assert!(
                file.path.is_file(),
                "expected file to exist: {}",
                file.path.display()
            );
            assert_eq!(file.path.extension().and_then(|e| e.to_str()), Some("toml"));
            assert_eq!(file.sha256.len(), 64);
        }
        Ok(())
    }

    #[test]
    fn scaffold_yaml_creates_hierarchy() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let report = scaffold(dir.path(), ManifestFormat::Yaml, false)?;

        assert_eq!(report.format, ManifestFormat::Yaml);
        assert_eq!(report.files.len(), 3);
        for file in &report.files {
            assert!(file.path.is_file());
            assert_eq!(file.path.extension().and_then(|e| e.to_str()), Some("yaml"));
            assert_eq!(file.sha256.len(), 64);
        }
        Ok(())
    }

    #[test]
    fn scaffold_json_produces_valid_json() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let report = scaffold(dir.path(), ManifestFormat::Json, false)?;

        assert_eq!(report.format, ManifestFormat::Json);
        assert_eq!(report.files.len(), 3);
        for file in &report.files {
            let content = fs::read_to_string(&file.path)?;
            let parsed: serde_json::Value = serde_json::from_str(&content)?;
            assert_eq!(parsed["schema_version"], 1);
            assert!(parsed["id"].is_string());
            assert_eq!(file.sha256.len(), 64);
        }
        Ok(())
    }

    #[test]
    fn scaffold_refuses_overwrite_without_force()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        scaffold(dir.path(), ManifestFormat::Toml, false)?;

        let err = scaffold(dir.path(), ManifestFormat::Toml, false);
        assert!(matches!(err, Err(Error::AlreadyExists { .. })));

        let forced = scaffold(dir.path(), ManifestFormat::Toml, true)?;
        assert_eq!(forced.files.len(), 3);
        Ok(())
    }
}
