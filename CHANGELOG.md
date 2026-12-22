# Changelog

All notable changes to `agent-dots` are documented in this file.

## [0.1.0] - 2026-12-23

Initial public release of `agent-dots`, covering Milestones 1 and 2 and Phase 0 dogfooding fixes.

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
