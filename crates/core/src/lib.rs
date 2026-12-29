//! Shared types for the Nox system runtime.

pub mod boot;
mod error;
pub mod generation;
mod ids;
pub mod inventory;
mod lifecycle;

pub use error::{CoreError, FailureKind, Invariant};
pub use ids::{InstanceId, PrincipalId, ProcessId, ProgramDigest, ProgramId};
pub use boot::{report as boot_report, BootReport, BootState, GateError, Readiness};
pub use generation::{Generations, PromotionError, PromotionRecord, SystemGeneration};
pub use inventory::{
    fingerprint, render_target, render_unit, services, start_order, validate as validate_inventory,
    InventoryError, ServiceSpec, TARGET,
};
pub use lifecycle::{transition, LifecycleState, PrincipalKind, ProcessState};

/// Workspace crate identity used by service skeletons.
pub const CRATE_NAME: &str = "nox-core";

#[cfg(test)]
mod tests;
