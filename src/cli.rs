use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use crate::adapter::TargetScope;
use crate::engine::{EvalContext, ResolutionError, Resolver, format_explain_text};
use crate::error::{Error, Result, exit_code};
use crate::hooks::{HookOutcome, HookPolicy, HookStage, run_hooks};
use crate::init::{self, ManifestFormat};
use crate::ir::{ProvenanceLog, ResolvedConfig};
use crate::mcp::{McpServer, McpServerConfig, serve_tcp};
use crate::secrets::ResolverRegistry;
use crate::sync::{
    ExportOptions, HarvestStrategy, collect_planned_files_with_scope, execute_rollback,
    list_generations, run_apply_with_patterns, run_diff_with_patterns, run_export, run_harvest,
};

/// Top-level CLI entrypoint for `agent-dots`.
#[derive(Debug, Parser)]
#[command(
    name = "agent-dots",
    version,
    about = "Object-oriented multi-harness dotfile and AI agent configuration sync",
    propagate_version = true
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Command,
}

/// Global flags shared across all subcommands.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// Directory containing manifest nodes (default: $XDG_CONFIG_HOME/agent-dots).
    #[arg(
        long,
        global = true,
        env = "AGENT_DOTS_CONFIG_DIR",
        value_name = "PATH"
    )]
    pub config_dir: Option<PathBuf>,

    /// Additional overlay manifest directories loaded alongside --config-dir (repeatable).
    #[arg(long = "overlay-dir", global = true, value_name = "PATH")]
    pub overlay_dirs: Vec<PathBuf>,

    /// Disallowed private URL pattern checked on public-tagged nodes (repeatable).
    #[arg(long = "private-url-pattern", global = true, value_name = "PATTERN")]
    pub private_url_patterns: Vec<String>,

    /// Directory for four-state DB and rollback generations (default: $XDG_STATE_HOME/agent-dots).
    #[arg(long, global = true, env = "AGENT_DOTS_STATE_DIR", value_name = "PATH")]
    pub state_dir: Option<PathBuf>,

    /// Root directory where rendered target files are written (default: $HOME).
    #[arg(
        long,
        global = true,
        env = "AGENT_DOTS_TARGET_DIR",
        value_name = "PATH"
    )]
    pub target_dir: Option<PathBuf>,

    /// Target node ID to evaluate.
    #[arg(long, global = true, value_name = "ID")]
    pub node: Option<String>,

    /// Active agent role selector.
    #[arg(long, global = true, value_name = "ROLE")]
    pub role: Option<String>,

    /// Active coding harness selector.
    #[arg(long, global = true, value_name = "HARNESS")]
    pub harness: Option<String>,

    /// Active model selector.
    #[arg(long, global = true, value_name = "MODEL")]
    pub model: Option<String>,

    /// Override OS selector.
    #[arg(long, global = true, value_name = "OS")]
    pub os: Option<String>,

    /// Active environment selector (for example host or pod).
    #[arg(long, global = true, value_name = "ENV")]
    pub env: Option<String>,

    /// Active profile selector.
    #[arg(long, global = true, value_name = "PROFILE")]
    pub profile: Option<String>,

    /// Override host selector.
    #[arg(long, global = true, value_name = "HOST")]
    pub host: Option<String>,

    /// Custom selector tags (may be passed multiple times).
    #[arg(long = "tag", global = true, value_name = "TAG")]
    pub tags: Vec<String>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,
}

/// Milestone 1 subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scaffold a starter agent-dots hierarchy (base, user, role).
    Init(InitArgs),

    /// Resolve the target node and print provenance for every field and list.
    Explain(ExplainArgs),

    /// Compile targets, run lints, and show unified diff against live disk.
    Diff(DiffArgs),

    /// Run lints, resolve secrets, stage atomically, write files, and record rollback manifest.
    Apply(ApplyArgs),

    /// Restore live files from a recorded XDG generation manifest.
    Rollback(RollbackArgs),

    /// Inspect local drift and optionally emit a clean overlay manifest.
    Harvest(HarvestArgs),

    /// Evaluate and run declarative package and tool installer hooks.
    Hooks(HooksArgs),

    /// Render resolved files into an output directory without reading state or resolving secrets.
    Export(ExportArgs),

    /// Run the stateless Streamable HTTP MCP server with 7-layer default-deny ACLs.
    Mcp(McpArgs),
}

/// Arguments for `agent-dots init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Target directory for the starter hierarchy (defaults to --config-dir or current directory).
    #[arg(value_name = "DIR")]
    pub dir: Option<PathBuf>,

    /// Manifest format for scaffolded nodes.
    #[arg(long, value_enum, default_value_t = ManifestFormat::Toml)]
    pub format: ManifestFormat,

    /// Overwrite existing scaffolded files.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `agent-dots explain`.
#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Filter provenance output to a specific canonical key path.
    #[arg(long, value_name = "PATH")]
    pub key: Option<String>,

    /// Include non-matching overlays skipped during selector evaluation.
    #[arg(long)]
    pub show_skipped: bool,
}

/// Target output scope for harness files (`project` or `user`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum TargetScopeArg {
    /// Place harness files at the project root (default).
    #[default]
    Project,
    /// Place harness files inside each harness's user home subdirectory.
    User,
}

impl From<TargetScopeArg> for TargetScope {
    fn from(value: TargetScopeArg) -> Self {
        match value {
            TargetScopeArg::Project => Self::Project,
            TargetScopeArg::User => Self::User,
        }
    }
}

/// Arguments for `agent-dots diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Exit with code 3 when drift is detected.
    #[arg(long)]
    pub check: bool,

    /// Harness output path layout relative to --target-dir.
    #[arg(long, value_enum, default_value_t = TargetScopeArg::Project)]
    pub scope: TargetScopeArg,
}

/// Arguments for `agent-dots apply`.
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Compile and validate without writing files or modifying state.
    #[arg(long)]
    pub dry_run: bool,

    /// Overwrite local drift without failing.
    #[arg(long)]
    pub force: bool,

    /// Skip declarative package and tool installer hooks during apply.
    #[arg(long)]
    pub no_hooks: bool,

    /// Harness output path layout relative to --target-dir.
    #[arg(long, value_enum, default_value_t = TargetScopeArg::Project)]
    pub scope: TargetScopeArg,
}

/// Arguments for `agent-dots rollback`.
#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Generation ID to restore (defaults to the latest applied generation).
    #[arg(value_name = "GEN")]
    pub generation: Option<String>,

    /// List recorded generations instead of rolling back.
    #[arg(long)]
    pub list: bool,

    /// Preview rollback actions without modifying files.
    #[arg(long)]
    pub dry_run: bool,

    /// Remove created files even if modified after apply.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `agent-dots harvest`.
#[derive(Debug, Args)]
pub struct HarvestArgs {
    /// Report harvestable drift without writing an overlay file (default when --write-overlay is omitted).
    #[arg(long)]
    pub dry_run: bool,

    /// Write harvested non-secret changes to an overlay manifest (TOML, YAML, or JSON).
    #[arg(long, value_name = "PATH")]
    pub write_overlay: Option<PathBuf>,

    /// Conflict-resolution strategy for files in three-way conflict.
    #[arg(long, value_enum, default_value_t = HarvestStrategy::Merge)]
    pub strategy: HarvestStrategy,

    /// Harness output path layout relative to --target-dir.
    #[arg(long, value_enum, default_value_t = TargetScopeArg::Project)]
    pub scope: TargetScopeArg,
}

/// Lifecycle stage filter for `agent-dots hooks`.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum HookStageArg {
    #[value(name = "pre_apply", alias = "pre-apply")]
    PreApply,
    #[value(name = "post_apply", alias = "post-apply")]
    PostApply,
}

impl From<HookStageArg> for HookStage {
    fn from(value: HookStageArg) -> Self {
        match value {
            HookStageArg::PreApply => Self::PreApply,
            HookStageArg::PostApply => Self::PostApply,
        }
    }
}

/// Arguments for `agent-dots hooks`.
#[derive(Debug, Args)]
pub struct HooksArgs {
    /// Run idempotency probes and report planned installs without executing install_cmd.
    #[arg(long)]
    pub dry_run: bool,

    /// Run only hooks belonging to the given lifecycle stage.
    #[arg(long, value_enum, value_name = "STAGE")]
    pub stage: Option<HookStageArg>,
}

/// Arguments for `agent-dots export`.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Destination directory where exported files are written.
    #[arg(long, value_name = "DIR")]
    pub out: PathBuf,

    /// Emit opaque `<redacted:secret://...>` placeholders instead of rejecting `secret://` references.
    #[arg(long)]
    pub redact_secrets: bool,

    /// Harness output path layout relative to --out.
    #[arg(long, value_enum, default_value_t = TargetScopeArg::Project)]
    pub scope: TargetScopeArg,
}

/// Arguments for `agent-dots mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Socket address to bind the stateless Streamable HTTP MCP server (e.g. 127.0.0.1:8080).
    #[arg(long, value_name = "ADDR")]
    pub bind: std::net::SocketAddr,

    /// Path to MCP server config file (.toml, .yaml, .yml, or .json).
    #[arg(long, value_name = "PATH")]
    pub config: PathBuf,
}

#[derive(Debug, Serialize)]
struct JsonError {
    error: String,
    exit_code: u8,
}

#[derive(Debug, Serialize)]
struct ExplainJsonOutput {
    target_node: String,
    eval_context: EvalContext,
    key_filter: Option<String>,
    resolved: ResolvedConfig,
    provenance: ProvenanceLog,
}

impl GlobalArgs {
    fn resolve_state_dir(&self) -> PathBuf {
        if let Some(dir) = &self.state_dir {
            return dir.clone();
        }
        if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("agent-dots");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("agent-dots");
        }
        PathBuf::from(".agent-dots-state")
    }

    fn resolve_target_dir(&self) -> PathBuf {
        if let Some(dir) = &self.target_dir {
            return dir.clone();
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home);
        }
        PathBuf::from(".")
    }

    fn resolve_config_dir(&self) -> PathBuf {
        if let Some(dir) = &self.config_dir {
            return dir.clone();
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("agent-dots");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join(".config").join("agent-dots");
        }
        PathBuf::from(".")
    }

    fn build_eval_context(&self) -> EvalContext {
        let mut ctx = EvalContext::from_host();
        if let Some(os) = &self.os {
            ctx.os = Some(os.clone());
        }
        if let Some(env) = &self.env {
            ctx.env = Some(env.clone());
        }
        if let Some(host) = &self.host {
            ctx.host = Some(host.clone());
        }
        if let Some(profile) = &self.profile {
            ctx.profile = Some(profile.clone());
        }
        if let Some(role) = &self.role {
            ctx.role = Some(role.clone());
        }
        if let Some(harness) = &self.harness {
            ctx.harness = Some(harness.clone());
        }
        if let Some(model) = &self.model {
            ctx.model = Some(model.clone());
        }
        for tag in &self.tags {
            if !tag.trim().is_empty() {
                ctx.tags.insert(tag.trim().to_owned());
            }
        }
        ctx
    }
}

/// Parse CLI arguments from the environment, execute the command, and return an exit code.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.global.json;
    let mut stdout = io::stdout().lock();

    match execute(cli, &mut stdout) {
        Ok(()) => ExitCode::from(exit_code::SUCCESS),
        Err(err) => {
            let mut stderr = io::stderr().lock();
            if json_mode {
                let payload = JsonError {
                    error: err.to_string(),
                    exit_code: err.exit_code(),
                };
                if let Ok(rendered) = serde_json::to_string_pretty(&payload) {
                    let _ = writeln!(stderr, "{rendered}");
                } else {
                    let _ = writeln!(stderr, "error: {err}");
                }
            } else {
                let _ = writeln!(stderr, "error: {err}");
            }
            err.to_exit_code()
        }
    }
}

/// Execute a parsed [`Cli`] command, writing standard output to `out`.
pub fn execute<W: Write>(cli: Cli, out: &mut W) -> Result<()> {
    match cli.command {
        Command::Init(args) => {
            let root = args
                .dir
                .or(cli.global.config_dir)
                .unwrap_or_else(|| PathBuf::from("."));
            let report = init::scaffold(&root, args.format, args.force)?;
            if cli.global.json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                writeln!(
                    out,
                    "Initialized {} starter hierarchy in {}",
                    report.format.extension(),
                    report.root.display()
                )
                .map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
                for file in &report.files {
                    writeln!(out, "  created {}", file.path.display()).map_err(|source| {
                        Error::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        }
                    })?;
                }
            }
            Ok(())
        }
        Command::Explain(args) => {
            let target_node = cli.global.node.as_deref().ok_or_else(|| {
                Error::Resolution(ResolutionError::TargetNodeNotFound {
                    node_id: "<missing --node argument>".to_owned(),
                })
            })?;
            let config_dir = cli.global.resolve_config_dir();
            let context = cli.global.build_eval_context();
            let resolver = Resolver::new();
            let resolved = resolver.resolve_dirs(
                &config_dir,
                &cli.global.overlay_dirs,
                target_node,
                &context,
            )?;

            if cli.global.json {
                let filtered = resolved
                    .provenance
                    .filtered(args.key.as_deref(), args.show_skipped);
                let payload = ExplainJsonOutput {
                    target_node: resolved.target_node.clone(),
                    eval_context: resolved.eval_context.clone(),
                    key_filter: args.key.clone(),
                    provenance: filtered,
                    resolved,
                };
                let rendered = serde_json::to_string_pretty(&payload)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                let text = format_explain_text(&resolved, args.key.as_deref(), args.show_skipped);
                write!(out, "{text}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            }
            Ok(())
        }
        Command::Diff(args) => {
            let target_node = cli.global.node.as_deref().ok_or_else(|| {
                Error::Resolution(ResolutionError::TargetNodeNotFound {
                    node_id: "<missing --node argument>".to_owned(),
                })
            })?;
            let config_dir = cli.global.resolve_config_dir();
            let state_dir = cli.global.resolve_state_dir();
            let target_dir = cli.global.resolve_target_dir();
            let context = cli.global.build_eval_context();
            let resolver = Resolver::new();
            let resolved = resolver.resolve_dirs(
                &config_dir,
                &cli.global.overlay_dirs,
                target_node,
                &context,
            )?;
            let planned = collect_planned_files_with_scope(
                &resolved,
                &target_dir,
                cli.global.harness.as_deref(),
                args.scope.into(),
            )?;
            let report = run_diff_with_patterns(
                &resolved,
                &planned,
                &state_dir,
                Some(&config_dir),
                &cli.global.private_url_patterns,
            )?;

            if cli.global.json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                for entry in &report.entries {
                    if let Some(diff_text) = &entry.diff {
                        write!(out, "{diff_text}").map_err(|source| Error::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        })?;
                    }
                }
            }

            if args.check && (report.has_changes || report.has_drift) {
                return Err(Error::DriftOrConflict(
                    "pending changes or local drift detected".to_owned(),
                ));
            }
            Ok(())
        }
        Command::Apply(args) => {
            let target_node = cli.global.node.as_deref().ok_or_else(|| {
                Error::Resolution(ResolutionError::TargetNodeNotFound {
                    node_id: "<missing --node argument>".to_owned(),
                })
            })?;
            let config_dir = cli.global.resolve_config_dir();
            let state_dir = cli.global.resolve_state_dir();
            let target_dir = cli.global.resolve_target_dir();
            let context = cli.global.build_eval_context();
            let resolver = Resolver::new();
            let resolved = resolver.resolve_dirs(
                &config_dir,
                &cli.global.overlay_dirs,
                target_node,
                &context,
            )?;
            let planned = collect_planned_files_with_scope(
                &resolved,
                &target_dir,
                cli.global.harness.as_deref(),
                args.scope.into(),
            )?;
            let hook_policy = HookPolicy::default();
            if !args.no_hooks && !resolved.package_hooks.is_empty() {
                let pre_report = run_hooks(
                    &resolved.target_node,
                    &resolved.package_hooks,
                    Some(HookStage::PreApply),
                    args.dry_run,
                    &hook_policy,
                )?;
                if pre_report.has_failures() {
                    return Err(Error::HookFailure(format!(
                        "pre_apply hook(s) failed: {}",
                        pre_report.failed_names().join(", ")
                    )));
                }
            }
            let secret_registry = ResolverRegistry::with_defaults();
            let report = run_apply_with_patterns(
                &resolved,
                &planned,
                &target_dir,
                &state_dir,
                Some(&config_dir),
                &secret_registry,
                args.dry_run,
                args.force,
                &cli.global.private_url_patterns,
            )?;
            if !args.no_hooks && !resolved.package_hooks.is_empty() {
                let post_report = run_hooks(
                    &resolved.target_node,
                    &resolved.package_hooks,
                    Some(HookStage::PostApply),
                    args.dry_run,
                    &hook_policy,
                )?;
                if post_report.has_failures() {
                    return Err(Error::HookFailure(format!(
                        "post_apply hook(s) failed: {}",
                        post_report.failed_names().join(", ")
                    )));
                }
            }

            if cli.global.json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                let label = if report.dry_run {
                    "Would apply"
                } else {
                    "Applied"
                };
                writeln!(
                    out,
                    "{label} node {} (created: {}, updated: {}, unchanged: {})",
                    report.target_node,
                    report.created.len(),
                    report.updated.len(),
                    report.unchanged.len()
                )
                .map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
                if let Some(gen_id) = &report.generation_id {
                    writeln!(out, "  generation: {gen_id}").map_err(|source| Error::Io {
                        path: PathBuf::from("<stdout>"),
                        source,
                    })?;
                }
            }
            Ok(())
        }
        Command::Rollback(args) => {
            let state_dir = cli.global.resolve_state_dir();
            if args.list {
                let generations = list_generations(&state_dir)?;
                if cli.global.json {
                    let rendered = serde_json::to_string_pretty(&generations)?;
                    writeln!(out, "{rendered}").map_err(|source| Error::Io {
                        path: PathBuf::from("<stdout>"),
                        source,
                    })?;
                } else {
                    for g in &generations {
                        writeln!(
                            out,
                            "{} (node: {}, entries: {})",
                            g.generation_id, g.target_node, g.entry_count
                        )
                        .map_err(|source| Error::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        })?;
                    }
                }
                return Ok(());
            }

            let report = execute_rollback(
                &state_dir,
                args.generation.as_deref(),
                args.dry_run,
                args.force,
            )?;
            if cli.global.json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                let label = if report.dry_run {
                    "Would roll back"
                } else {
                    "Rolled back"
                };
                writeln!(
                    out,
                    "{label} generation {} (restored: {}, removed: {})",
                    report.generation_id,
                    report.restored.len(),
                    report.removed.len()
                )
                .map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            }
            Ok(())
        }
        Command::Harvest(args) => {
            let target_node = cli.global.node.as_deref().ok_or_else(|| {
                Error::Resolution(ResolutionError::TargetNodeNotFound {
                    node_id: "<missing --node argument>".to_owned(),
                })
            })?;
            let config_dir = cli.global.resolve_config_dir();
            let state_dir = cli.global.resolve_state_dir();
            let target_dir = cli.global.resolve_target_dir();
            let context = cli.global.build_eval_context();
            let resolver = Resolver::new();
            let resolved = resolver.resolve_dirs(
                &config_dir,
                &cli.global.overlay_dirs,
                target_node,
                &context,
            )?;
            let planned = collect_planned_files_with_scope(
                &resolved,
                &target_dir,
                cli.global.harness.as_deref(),
                args.scope.into(),
            )?;
            let write_overlay = if args.dry_run {
                None
            } else {
                args.write_overlay.as_deref()
            };
            let report = run_harvest(
                &resolved.target_node,
                &planned,
                &target_dir,
                &state_dir,
                args.strategy,
                write_overlay,
            )?;

            if cli.global.json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else if report.entries.is_empty() {
                writeln!(
                    out,
                    "No local drift detected for node {}",
                    report.target_node
                )
                .map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                writeln!(
                    out,
                    "Harvest plan for node {} ({} drifted file(s), strategy: {:?})",
                    report.target_node,
                    report.entries.len(),
                    report.strategy
                )
                .map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
                for entry in &report.entries {
                    writeln!(out, "  {:?}: {}", entry.state, entry.path.display()).map_err(
                        |source| Error::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        },
                    )?;
                    if let Some(diff) = &entry.diff {
                        write!(out, "{diff}").map_err(|source| Error::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        })?;
                    }
                }
                if let Some(overlay) = &report.overlay_path {
                    writeln!(out, "Wrote overlay manifest to {}", overlay.display()).map_err(
                        |source| Error::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        },
                    )?;
                }
            }
            Ok(())
        }
        Command::Hooks(args) => {
            let target_node = cli.global.node.as_deref().ok_or_else(|| {
                Error::Resolution(ResolutionError::TargetNodeNotFound {
                    node_id: "<missing --node argument>".to_owned(),
                })
            })?;
            let config_dir = cli.global.resolve_config_dir();
            let context = cli.global.build_eval_context();
            let resolver = Resolver::new();
            let resolved = resolver.resolve_dirs(
                &config_dir,
                &cli.global.overlay_dirs,
                target_node,
                &context,
            )?;
            let stage_filter = args.stage.map(HookStage::from);
            let policy = HookPolicy::default();
            let report = run_hooks(
                &resolved.target_node,
                &resolved.package_hooks,
                stage_filter,
                args.dry_run,
                &policy,
            )?;

            if cli.global.json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                for entry in &report.entries {
                    let outcome = match entry.outcome {
                        HookOutcome::AlreadyInstalled => "already_installed",
                        HookOutcome::WouldInstall => "would_install",
                        HookOutcome::Installed => "installed",
                        HookOutcome::Failed => "failed",
                        HookOutcome::Skipped => "skipped",
                    };
                    writeln!(out, "{outcome} [{}] {}", entry.stage, entry.name).map_err(
                        |source| Error::Io {
                            path: PathBuf::from("<stdout>"),
                            source,
                        },
                    )?;
                }
            }

            if report.has_failures() {
                return Err(Error::HookFailure(format!(
                    "hook(s) failed: {}",
                    report.failed_names().join(", ")
                )));
            }
            Ok(())
        }
        Command::Export(args) => {
            let target_node = cli.global.node.as_deref().ok_or_else(|| {
                Error::Resolution(ResolutionError::TargetNodeNotFound {
                    node_id: "<missing --node argument>".to_owned(),
                })
            })?;
            let config_dir = cli.global.resolve_config_dir();
            let context = cli.global.build_eval_context();
            let resolver = Resolver::new();
            let resolved = resolver.resolve_dirs(
                &config_dir,
                &cli.global.overlay_dirs,
                target_node,
                &context,
            )?;

            // Collect planned files against a temporary staging root so `args.out` is not
            // created or modified if lint gates or secret checks fail.
            let staging_root = tempfile::tempdir().map_err(|source| Error::Io {
                path: args.out.clone(),
                source,
            })?;
            let mut planned = collect_planned_files_with_scope(
                &resolved,
                staging_root.path(),
                cli.global.harness.as_deref(),
                args.scope.into(),
            )?;
            let staging_canon = std::fs::canonicalize(staging_root.path())
                .unwrap_or_else(|_| staging_root.path().to_path_buf());
            for file in &mut planned {
                if let Ok(rel) = file.path.strip_prefix(staging_root.path()) {
                    file.path = rel.to_path_buf();
                } else if let Ok(rel) = file.path.strip_prefix(&staging_canon) {
                    file.path = rel.to_path_buf();
                }
            }

            let options = ExportOptions {
                out_dir: args.out,
                redact_secrets: args.redact_secrets,
                config_dir: Some(config_dir),
                private_url_patterns: cli.global.private_url_patterns,
            };
            let report = run_export(&resolved, &planned, &options)?;

            if cli.global.json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                writeln!(
                    out,
                    "Exported node {} to {} ({} file(s), redacted secrets: {}, manifest: {})",
                    report.target_node,
                    report.out_dir.display(),
                    report.files.len(),
                    report.redacted_secret_count,
                    report.manifest_sha256
                )
                .map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            }
            Ok(())
        }
        Command::Mcp(args) => {
            let config = McpServerConfig::from_file(&args.config)?;
            let config_dir = cli.global.resolve_config_dir();
            let state_dir = cli.global.resolve_state_dir();
            let target_dir = cli.global.resolve_target_dir();
            let server = McpServer::with_stderr_audit(
                config,
                config_dir,
                cli.global.overlay_dirs,
                state_dir,
                target_dir,
                cli.global.private_url_patterns,
            )?;
            let signal_server = std::sync::Arc::clone(&server);
            let _ = ctrlc::set_handler(move || {
                signal_server.begin_drain();
            });
            if cli.global.json {
                let payload = serde_json::json!({
                    "event": "mcp_server_starting",
                    "bind": args.bind.to_string(),
                    "endpoint": "/mcp",
                    "stateless": true,
                });
                let rendered = serde_json::to_string_pretty(&payload)?;
                writeln!(out, "{rendered}").map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            } else {
                writeln!(
                    out,
                    "Serving stateless MCP endpoint at http://{}/mcp",
                    args.bind
                )
                .map_err(|source| Error::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
            }
            serve_tcp(args.bind, server)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parse_global_flags_with_subcommand() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from([
            "agent-dots",
            "--config-dir",
            "/tmp/cfg",
            "--state-dir",
            "/tmp/state",
            "--node",
            "role/task-worker",
            "--harness",
            "claude",
            "--json",
            "diff",
            "--check",
        ])?;

        assert_eq!(cli.global.config_dir, Some(PathBuf::from("/tmp/cfg")));
        assert_eq!(cli.global.state_dir, Some(PathBuf::from("/tmp/state")));
        assert_eq!(cli.global.node.as_deref(), Some("role/task-worker"));
        assert_eq!(cli.global.harness.as_deref(), Some("claude"));
        assert!(cli.global.json);
        assert!(matches!(
            cli.command,
            Command::Diff(DiffArgs { check: true, .. })
        ));
        Ok(())
    }
}
