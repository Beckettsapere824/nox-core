//! Health checks and automatic rollback (T80).
//!
//! A generation that installed and passed its trial can still be broken at
//! runtime. The health check runs after activation and, on failure, moves the
//! pointer back to the previous generation. Two rules:
//!
//! 1. **A failed health check is a rollback, not a warning.** The generation
//!    stays installed for diagnosis, but it does not stay active.
//! 2. **A revocation takes effect on the next call from a running instance.**
//!    The check is against the current revocation set, not a cached decision, so
//!    a package revoked mid-run fails on the next invocation rather than at the
//!    next restart.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One health check result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HealthCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HealthReport {
    pub generation: String,
    pub checks: Vec<HealthCheck>,
}

impl HealthReport {
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.passed)
    }

    pub fn failures(&self) -> Vec<&HealthCheck> {
        self.checks.iter().filter(|c| !c.passed).collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HealthError {
    /// The report has no checks, so it proves nothing.
    Empty,
    Failed { failures: Vec<String> },
}

/// Evaluate a health report. An empty report is a failure: a check that ran
/// nothing did not check anything.
pub fn evaluate(report: &HealthReport) -> Result<(), HealthError> {
    if report.checks.is_empty() {
        return Err(HealthError::Empty);
    }
    let failures: Vec<String> = report
        .failures()
        .iter()
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(HealthError::Failed { failures })
    }
}

/// The revocation set. A revoked package fails on the next call.
#[derive(Clone, Debug, Default)]
pub struct Revocations {
    /// Package id to the reason it was revoked.
    revoked: BTreeMap<String, String>,
}

impl Revocations {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revoke(&mut self, package_id: &str, reason: &str) {
        self.revoked
            .insert(package_id.to_string(), reason.to_string());
    }

    pub fn is_revoked(&self, package_id: &str) -> bool {
        self.revoked.contains_key(package_id)
    }

    pub fn reason(&self, package_id: &str) -> Option<&str> {
        self.revoked.get(package_id).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.revoked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallError {
    /// The package is revoked. A running instance fails on this call.
    Revoked { package_id: String, reason: String },
    /// The generation is not the active one and the caller is a new spawn.
    StaleGeneration { active: String, requested: String },
}

/// Check a call from a running instance.
///
/// The revocation check runs on every call, and it comes before the generation
/// check: a revoked package fails even if it is still the active generation.
pub fn check_call(
    revocations: &Revocations,
    package_id: &str,
    active_generation: &str,
    instance_generation: &str,
    is_new_spawn: bool,
) -> Result<(), CallError> {
    if revocations.is_revoked(package_id) {
        return Err(CallError::Revoked {
            package_id: package_id.to_string(),
            reason: revocations
                .reason(package_id)
                .unwrap_or("revoked")
                .to_string(),
        });
    }
    // A running instance keeps its generation; only a new spawn must match the
    // active one.
    if is_new_spawn && instance_generation != active_generation {
        return Err(CallError::StaleGeneration {
            active: active_generation.to_string(),
            requested: instance_generation.to_string(),
        });
    }
    Ok(())
}

/// The result of a health-triggered rollback.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    pub from_generation: String,
    pub to_generation: String,
    pub reason: String,
    pub forced: bool,
}

/// Decide whether a failed health report forces a rollback.
pub fn rollback_required(report: &HealthReport) -> bool {
    !report.passed()
}

/// Build the rollback record.
pub fn rollback_outcome(
    report: &HealthReport,
    to_generation: &str,
) -> Option<RollbackOutcome> {
    if report.passed() {
        return None;
    }
    let reason = report
        .failures()
        .iter()
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect::<Vec<_>>()
        .join("; ");
    Some(RollbackOutcome {
        from_generation: report.generation.clone(),
        to_generation: to_generation.to_string(),
        reason,
        forced: true,
    })
}
