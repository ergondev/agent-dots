//! Declarative package and tool installer hook planner and runner.

pub mod runner;

pub use crate::frontend::HookStage;
pub use runner::{
    HookOutcome, HookPlanEntry, HookPolicy, HookReport, HookResult, redact_output, run_hooks,
    validate_command,
};
