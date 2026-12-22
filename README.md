# agent-dots

Object-oriented multi-harness dotfile and AI agent configuration sync.

`agent-dots` is a single Rust binary (Apache-2.0, Rust 2024 edition) that compiles inherited user, role, host, and environment manifests into a canonical intermediate representation (IR), validates them with built-in lint and secret checks, and projects clean native configuration files for multiple coding harnesses.

## Why agent-dots

AI coding tools store instructions, permissions, hooks, and MCP servers in different formats and paths. `agent-dots` gives you one inherited source of truth:

```text
user + role + host/env overlays (TOML / YAML / JSON)
        |
        v
  Canonical IR + provenance log
        |
        v
  Lint gate + secret boundary checks
        |
        v
  Harness adapters (Claude Code, Codex, Gemini)
```

- **Object-oriented inheritance**: Compose configurations from a shared `base`, user nodes, agent roles, and conditional overlays selected by `os`, `env`, `profile`, `host`, `role`, `harness`, `model`, or custom `tag`.
- **Multi-format frontends**: Mix `.toml`, `.yaml`/`.yml`, and `.json` manifests freely in the same hierarchy. All three decode into the same canonical IR.
- **Deterministic provenance**: Every resolved field and list item tracks the node and priority that set it.
- **Safe sync lifecycle**: Atomic staging, four-state drift detection, and XDG generation snapshots for clean rollbacks. No `.bak` clutter next to live configs.

## Supported Milestone 1 Adapters

| Harness | Target Outputs |
| --- | --- |
| Claude Code | `CLAUDE.md`, `.claude/settings.json` |
| Codex | `AGENTS.md`, `.codex/config.toml` |
| Gemini | `GEMINI.md`, `.gemini/settings.json` |

## Install and Build

Pre-built release binaries for Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`) are published on the [GitHub Releases](https://github.com/ergondev/agent-dots/releases) page with `SHA256SUMS.txt`.

To build from source, Rust (2024 edition) is required:

```bash
cargo build --release
```

The compiled binary is at `target/release/agent-dots`.

## Quickstart

### 1. Scaffold a starter hierarchy

```bash
agent-dots init ./my-dots --format toml
```

You can also scaffold with `--format yaml` or `--format json`.

### 2. Mix TOML, YAML, and JSON manifests

All three formats are interchangeable in the same config directory.

`base.toml`:

```toml
schema_version = 1
id = "base"
kind = "base"
priority = 0

[instructions]
append = ["Prefer small, focused commits."]
```

`roles/developer.yaml`:

```yaml
schema_version: 1
id: role/developer
kind: role
extends:
  - base
priority: 10
instructions:
  append:
    - Run tests before opening a pull request.
permissions:
  allow:
    - "Bash(cargo test *)"
```

`overlays/linux.json`:

```json
{
  "schema_version": 1,
  "id": "overlay/linux",
  "kind": "overlay",
  "extends": ["role/developer"],
  "priority": 20,
  "selector": {
    "os": "linux"
  },
  "settings": {
    "theme": "dark"
  }
}
```

### 3. Inspect provenance with `explain`

```bash
agent-dots explain \
  --config-dir ./my-dots \
  --node role/developer \
  --os linux
```

Add `--key <PATH>` to filter to a single canonical key, `--show-skipped` to inspect non-matching overlays, or `--json` for machine-readable output.

### 4. Check drift with `diff --check`

```bash
agent-dots diff \
  --config-dir ./my-dots \
  --state-dir ./state \
  --target-dir "$HOME" \
  --node role/developer \
  --os linux \
  --check
```

`--check` exits with code `0` when live disk matches the rendered targets and code `3` when drift or pending changes exist.

### 5. Apply changes

```bash
agent-dots apply \
  --config-dir ./my-dots \
  --state-dir ./state \
  --target-dir "$HOME" \
  --node role/developer \
  --os linux
```

Use `--dry-run` to compile and validate without writing files, or `--force` to overwrite local drift.

### 6. Roll back a generation

List recorded generations:

```bash
agent-dots rollback --state-dir ./state --target-dir "$HOME" --list
```

Restore the latest generation (or pass a specific generation ID):

```bash
agent-dots rollback --state-dir ./state --target-dir "$HOME"
```

## CLI Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (clean state or apply/rollback completed) |
| `1` | Unexpected I/O or runtime error |
| `2` | Invalid CLI arguments or usage error |
| `3` | Drift detected in `--check` mode or unforced conflict |
| `4` | Inheritance resolution error (missing parent, cycle, or conflict) |
| `5` | Policy, lint, or trust-boundary violation |
| `6` | Secret resolution failure |

## Built-in Lint and Secret Safety

- **Policy and lint gate**: Enforces instruction byte caps, validates hook/permission safety rules, and rejects broken links before writing target files.
- **No plaintext secrets in manifests**: Manifests hold secret references, not raw credentials. Phase-2 secret resolution runs at `apply` time via pluggable resolvers.
- **Trust boundaries**: Separates `host_trusted` and untrusted scopes to prevent privilege escalation across overlays.
- **Rust safety**: Compiled with `unsafe_code = "forbid"` and strict Clippy lints (`unwrap_used`, `expect_used`, `dbg_macro`, `todo` denied).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
