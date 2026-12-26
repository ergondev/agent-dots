# Changelog

All notable changes to `agent-dots` are documented in this file.

## [0.1.0] - 2026-12-27

Initial public release of `agent-dots`, covering Milestones 1, 2, and 3 and Phase 0 dogfooding fixes.

### Added
- Multi-format manifest frontends supporting `.toml`, `.yaml`/`.yml`, and `.json` files in the same hierarchy.
- Object-oriented inheritance resolver with `extends`, `priority`, conditional `selector` overlays, and `explain` provenance inspection.
- Built-in lint and policy gate covering instruction byte caps, hook/permission safety rules, broken links, and trust boundaries.
- Ten harness adapters for projecting canonical IR into native agent configurations.
- Two-phase `secret://` resolver keeping plaintext credentials out of manifests and resolving secrets at apply time.
- Four-state sync lifecycle (`diff`, `apply`, `rollback`) with atomic staging and XDG generation snapshots.
- Bidirectional `harvest` command with 3-way merge support.
- Declarative installer `hooks`.
- `--overlay-dir` support for external overlay directories.
- `content_file` and `source_path` manifest references for external content.
- Generic dotfile adapter for non-harness files.
- `--scope project|user` targeting for project-level and user-level configuration sync.
- Recursive `plugin_bundles` and `skills` directory projection with safe relative path validation.
- Pluggable store backends (`LocalFsStore`, `GitRepoStore`, and SigV4 `S3Store`) coordinated by `StoreOrchestrator` with per-store trust zones and read-only enforcement.
- Canonical `agent-dots-v1` JSON Schema, validation fixtures, and gRPC protobuf contract (`proto/agent_dots/v1/agent_dots.proto`).
- Credential-free `export` command, `--json` machine-readable CLI output, and `DotsClient` Rust library facade.
- Stateless Streamable HTTP MCP server (`agent-dots mcp serve`, MCP `2025-06-18`) with bearer token authentication, 7-layer default-deny ACLs, per-token rate limiting, structured audit logging, and graceful drain.
