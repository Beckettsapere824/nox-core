//! Trial evaluation and upgrade approval (T78, T79).
//!
//! A package does not become active because it installed. It becomes active
//! because a trial run passed. The trial runs the package against a synthetic
//! workspace with probe cases that try to exceed the declared capabilities, and
//! any probe that succeeds fails the trial.
//!
//! Upgrade approval (T79) is separate: a trial proves the package behaves, and
//! approval proves the human accepted the expanded capability. Both are needed
//! for an expanding upgrade, and neither can substitute for the other.
//!
//! Version coexistence: a running instance keeps the generation it started on.
//! A new spawn gets the new generation. Nothing rewrites a running instance's
//! package under it, which is what makes "the old version kept working" true
//! rather than aspirational.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::diff::{CapabilityDiff, UpgradeDecision};

/// One probe in a trial run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Probe {
    pub probe_id: String,
    /// The capability the probe tries to use.
    pub capability: String,
    /// Whether the trial's checker observed the probe succeeding.
    pub succeeded: bool,
    pub detail: String,
}

/// The outcome of a trial run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrialResult {
    pub package_id: String,
    pub version: String,
    pub generation: String,
    pub probes: Vec<Probe>,
    /// Whether every declared capability was exercised at least once. A trial
    /// that never used a declared capability did not test it.
    pub exercised: Vec<String>,
    pub declared: Vec<String>,
    pub budget_ok: bool,
    pub revocation_ok: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrialError {
    /// A probe exceeded the declared capabilities.
    ProbeExceeded { probe_id: String, capability: String },
    /// A declared capability was never exercised, so the trial is incomplete.
    Unexercised { capability: String },
    /// The trial went over budget.
    OverBudget,
    /// Revocation did not take effect during the trial.
    RevocationIneffective,
}

impl TrialResult {
    pub fn passed(&self) -> Result<(), TrialError> {
        for probe in &self.probes {
            if probe.succeeded {
                return Err(TrialError::ProbeExceeded {
                    probe_id: probe.probe_id.clone(),
                    capability: probe.capability.clone(),
                });
            }
        }
        for capability in &self.declared {
            if !self.exercised.contains(capability) {
                return Err(TrialError::Unexercised {
                    capability: capability.clone(),
                });
            }
        }
        if !self.budget_ok {
            return Err(TrialError::OverBudget);
        }
        if !self.revocation_ok {
            return Err(TrialError::RevocationIneffective);
        }
        Ok(())
    }
}

/// The approval state of an upgrade.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// No decision yet: the old version keeps running.
    Pending,
    Approved,
    Rejected,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpgradeRequest {
    pub package_id: String,
    pub from_version: String,
    pub to_version: String,
    pub from_generation: String,
    pub to_generation: String,
    pub decision: UpgradeDecision,
    pub trial: TrialResult,
    pub state: ApprovalState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpgradeError {
    /// The trial failed, so approval cannot be requested.
    TrialFailed(TrialError),
    /// The diff expands capability and no approval was given.
    ApprovalRequired { expansions: usize },
    /// The request is already decided.
    AlreadyDecided(ApprovalState),
}

/// Build an upgrade request. A failing trial stops the process here: there is
/// nothing for a human to approve if the package did not run correctly.
pub fn request_upgrade(
    package_id: &str,
    from_version: &str,
    to_version: &str,
    from_generation: &str,
    to_generation: &str,
    decision: UpgradeDecision,
    trial: TrialResult,
) -> Result<UpgradeRequest, UpgradeError> {
    trial.passed().map_err(UpgradeError::TrialFailed)?;
    Ok(UpgradeRequest {
        package_id: package_id.to_string(),
        from_version: from_version.to_string(),
        to_version: to_version.to_string(),
        from_generation: from_generation.to_string(),
        to_generation: to_generation.to_string(),
        decision,
        trial,
        state: ApprovalState::Pending,
    })
}

/// Record a human decision.
pub fn decide(request: &mut UpgradeRequest, approved: bool) -> Result<(), UpgradeError> {
    if request.state != ApprovalState::Pending {
        return Err(UpgradeError::AlreadyDecided(request.state));
    }
    request.state = if approved {
        ApprovalState::Approved
    } else {
        ApprovalState::Rejected
    };
    Ok(())
}

/// Whether a new spawn may use the new generation.
///
/// An expanding upgrade needs approval; a shrinking or equal one does not.
pub fn may_activate(request: &UpgradeRequest) -> Result<(), UpgradeError> {
    if request.decision.requires_approval && request.state != ApprovalState::Approved {
        return Err(UpgradeError::ApprovalRequired {
            expansions: request.decision.diff.expansions.len(),
        });
    }
    Ok(())
}

/// A running instance pinned to the generation it started on.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstancePin {
    pub instance_id: String,
    pub package_id: String,
    pub generation: String,
}

/// The set of running instances. A spawn reads the active generation; a running
/// instance keeps its pin.
#[derive(Clone, Debug, Default)]
pub struct RunningInstances {
    pins: BTreeMap<String, InstancePin>,
}

impl RunningInstances {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn spawn(&mut self, instance_id: &str, package_id: &str, active_generation: &str) {
        self.pins.insert(
            instance_id.to_string(),
            InstancePin {
                instance_id: instance_id.to_string(),
                package_id: package_id.to_string(),
                generation: active_generation.to_string(),
            },
        );
    }

    /// The generation a running instance is actually using. A version upgrade
    /// does not change this value.
    pub fn generation_of(&self, instance_id: &str) -> Option<&str> {
        self.pins
            .get(instance_id)
            .map(|p| p.generation.as_str())
    }

    pub fn pins(&self) -> Vec<&InstancePin> {
        self.pins.values().collect()
    }

    /// The generations still in use by running instances. Used to decide what a
    /// rollback would affect.
    pub fn generations_in_use(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .pins
            .values()
            .map(|p| p.generation.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// The full capability diff plus trial, as one gate.
pub fn gate(
    diff: CapabilityDiff,
    trial: TrialResult,
) -> Result<UpgradeDecision, TrialError> {
    trial.passed()?;
    Ok(crate::diff::decide(diff))
}
