//! Crash recovery by replay (T57, I6).
//!
//! The event log is the truth; in-memory state is a cache. Recovery rebuilds
//! instance state, budget and capability from the log, and **does not re-run a
//! completed step**.
//!
//! Two failure shapes this module is written against:
//! - A replay that resets the budget. Budget is rebuilt from committed
//!   amounts, never from the limit.
//! - A replay that re-executes a step whose effect already happened. Completed
//!   steps come back as `AlreadyDone`, so the effect is skipped.
//!
//! The recovery itself is a pure function over a log snapshot, so it can be
//! exercised by a real `kill -9` test without the recovery depending on the
//! process that died.

use std::collections::HashMap;

use nox_core::LifecycleState;
use serde::{Deserialize, Serialize};

/// One durable event, as written by the daemon.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveryEvent {
    pub seq: u64,
    pub instance_id: String,
    pub kind: RecoveryKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecoveryKind {
    Created {
        principal_id: String,
        session_id: String,
        depth_remaining: u8,
    },
    Transitioned {
        to: LifecycleState,
    },
    StepStarted {
        step_id: String,
        idempotency_key: String,
    },
    StepCompleted {
        step_id: String,
        outcome_digest: String,
    },
    BudgetCommitted {
        account: String,
        money_micro_usd: u64,
    },
    CapabilityGranted {
        capability_id: String,
    },
}

/// Recovered state for one instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredInstance {
    pub instance_id: String,
    pub principal_id: String,
    pub session_id: String,
    pub state: LifecycleState,
    pub depth_remaining: u8,
    pub capability_ids: Vec<String>,
    /// Steps that completed, with their recorded outcome.
    pub completed_steps: HashMap<String, String>,
    /// Steps that started but never completed: recovery must reconcile these.
    pub open_steps: Vec<String>,
}

/// Recovered budget: committed amounts only, never the limit.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecoveredBudget {
    pub committed: HashMap<String, u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Recovery {
    pub instances: HashMap<String, RecoveredInstance>,
    pub budget: RecoveredBudget,
    /// The last sequence applied.
    pub last_seq: u64,
    /// Events that could not be applied, with the reason. A non-empty list is a
    /// failed recovery, not a warning.
    pub anomalies: Vec<String>,
}

impl Recovery {
    /// Rebuild state from an ordered event log.
    ///
    /// Order matters and a gap is an anomaly: replaying a log with a hole would
    /// silently produce a state that never existed.
    pub fn replay(events: &[RecoveryEvent]) -> Self {
        let mut recovery = Recovery::default();
        for event in events {
            if event.seq != recovery.last_seq + 1 {
                recovery.anomalies.push(format!(
                    "sequence gap: expected {}, got {}",
                    recovery.last_seq + 1,
                    event.seq
                ));
                return recovery;
            }
            recovery.last_seq = event.seq;

            match &event.kind {
                RecoveryKind::Created {
                    principal_id,
                    session_id,
                    depth_remaining,
                } => {
                    recovery.instances.insert(
                        event.instance_id.clone(),
                        RecoveredInstance {
                            instance_id: event.instance_id.clone(),
                            principal_id: principal_id.clone(),
                            session_id: session_id.clone(),
                            state: LifecycleState::Created,
                            depth_remaining: *depth_remaining,
                            capability_ids: Vec::new(),
                            completed_steps: HashMap::new(),
                            open_steps: Vec::new(),
                        },
                    );
                }
                RecoveryKind::Transitioned { to } => {
                    match recovery.instances.get_mut(&event.instance_id) {
                        Some(instance) => instance.state = *to,
                        None => recovery.anomalies.push(format!(
                            "transition for unknown instance {}",
                            event.instance_id
                        )),
                    }
                }
                RecoveryKind::StepStarted {
                    step_id,
                    idempotency_key: _,
                } => {
                    if let Some(instance) = recovery.instances.get_mut(&event.instance_id) {
                        instance.open_steps.push(step_id.clone());
                    }
                }
                RecoveryKind::StepCompleted {
                    step_id,
                    outcome_digest,
                } => {
                    if let Some(instance) = recovery.instances.get_mut(&event.instance_id) {
                        instance.completed_steps.insert(step_id.clone(), outcome_digest.clone());
                        instance.open_steps.retain(|s| s != step_id);
                    }
                }
                RecoveryKind::BudgetCommitted {
                    account,
                    money_micro_usd,
                } => {
                    *recovery
                        .budget
                        .committed
                        .entry(account.clone())
                        .or_insert(0) += money_micro_usd;
                }
                RecoveryKind::CapabilityGranted { capability_id } => {
                    if let Some(instance) = recovery.instances.get_mut(&event.instance_id) {
                        instance.capability_ids.push(capability_id.clone());
                    }
                }
            }
        }
        recovery
    }

    /// Was this step already completed before the crash? If so, its effect must
    /// not run again.
    pub fn step_already_done(
        &self,
        instance_id: &str,
        step_id: &str,
    ) -> Option<&String> {
        self.instances
            .get(instance_id)
            .and_then(|i| i.completed_steps.get(step_id))
    }

    /// Steps that were in flight when the process died. These need
    /// reconciliation with the external system, not a blind retry.
    pub fn steps_to_reconcile(&self, instance_id: &str) -> Vec<String> {
        self.instances
            .get(instance_id)
            .map(|i| i.open_steps.clone())
            .unwrap_or_default()
    }

    pub fn is_clean(&self) -> bool {
        self.anomalies.is_empty()
    }

    /// What the budget says was committed for an account. A recovery that
    /// reports the limit here would be the "budget reset" bug.
    pub fn committed(&self, account: &str) -> u64 {
        self.budget.committed.get(account).copied().unwrap_or(0)
    }
}

/// A step runner that consults recovery first: a completed step returns its
/// recorded outcome without running the effect.
pub fn resume_step<F>(
    recovery: &Recovery,
    instance_id: &str,
    step_id: &str,
    effect: F,
) -> Result<String, String>
where
    F: FnOnce() -> String,
{
    if let Some(done) = recovery.step_already_done(instance_id, step_id) {
        return Ok(done.clone());
    }
    if recovery
        .steps_to_reconcile(instance_id)
        .iter()
        .any(|s| s == step_id)
    {
        return Err(format!(
            "step {step_id} was in flight at the crash; reconcile before running it"
        ));
    }
    Ok(effect())
}
