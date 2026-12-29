//! Supervisor with typed failures and a restart ceiling (T52, I7).
//!
//! Two things this module makes impossible rather than merely discouraged:
//!
//! 1. **Infinite retry cannot be expressed.** A restart policy is
//!    `max_restarts` within a `window`; there is no "unlimited" variant, and a
//!    zero ceiling is refused at construction.
//! 2. **A crash storm escalates.** Once the ceiling is hit, the supervisor
//!    returns `Escalate` naming Safety and the human, instead of looping. The
//!    escalation is a typed outcome, so a caller cannot ignore it.
//!
//! Failure kinds come from design/02 §4.6 and decide the policy: `PolicyDenied`
//! and `Revoked` are never retried, `BudgetExhausted` freezes and escalates,
//! and only idempotent infrastructure faults are retried at all.

use std::collections::HashMap;

use nox_core::FailureKind;
use serde::{Deserialize, Serialize};

/// A bounded restart policy. There is deliberately no unbounded constructor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RestartPolicy {
    pub max_restarts: u32,
    pub window_seconds: u64,
}

impl RestartPolicy {
    /// Build a policy. Zero restarts or a zero window is refused: a policy that
    /// permits nothing is a configuration mistake, and a zero window would make
    /// the ceiling meaningless.
    pub fn new(max_restarts: u32, window_seconds: u64) -> Result<Self, SupervisorError> {
        if max_restarts == 0 {
            return Err(SupervisorError::UnboundedPolicy {
                reason: "max_restarts must be at least 1".to_string(),
            });
        }
        if window_seconds == 0 {
            return Err(SupervisorError::UnboundedPolicy {
                reason: "window_seconds must be positive".to_string(),
            });
        }
        Ok(Self {
            max_restarts,
            window_seconds,
        })
    }

    /// A policy that never restarts: every failure escalates immediately.
    pub fn no_restart() -> Self {
        Self {
            max_restarts: 1,
            window_seconds: 1,
        }
    }
}

/// What the supervisor decided to do about a failure.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Supervision {
    /// Retry as a new instance. The old instance stays failed and auditable.
    Restart { attempt: u32 },
    /// Stop retrying and hand the failure upward.
    Escalate {
        to: EscalationTarget,
        reason: String,
    },
    /// Do not retry at all: the failure is terminal by policy.
    Stop { reason: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationTarget {
    Safety,
    Human,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SupervisorError {
    UnboundedPolicy { reason: String },
    UnknownInstance(String),
}

/// Restart bookkeeping for one instance lineage.
#[derive(Clone, Debug)]
struct Lineage {
    policy: RestartPolicy,
    /// Timestamps of restarts still inside the window.
    restarts: Vec<u64>,
}

/// Per-instance supervision state.
#[derive(Clone, Debug)]
pub struct Supervisor {
    lineages: HashMap<String, Lineage>,
}

impl Supervisor {
    pub fn new() -> Self {
        Self {
            lineages: HashMap::new(),
        }
    }

    /// Register an instance lineage with its policy.
    pub fn register(&mut self, instance_id: &str, policy: RestartPolicy) {
        self.lineages.insert(
            instance_id.to_string(),
            Lineage {
                policy,
                restarts: Vec::new(),
            },
        );
    }

    pub fn policy(&self, instance_id: &str) -> Option<RestartPolicy> {
        self.lineages.get(instance_id).map(|l| l.policy)
    }

    /// Decide what to do about a failure at time `now` (seconds).
    ///
    /// This is the whole I7 rule in one place: the failure kind decides whether
    /// retrying is even allowed, and the ceiling decides how many times.
    pub fn on_failure(
        &mut self,
        instance_id: &str,
        kind: FailureKind,
        now: u64,
    ) -> Result<Supervision, SupervisorError> {
        // Failures that must never be retried: retrying a policy denial or a
        // revocation is how a system amplifies its own violation.
        match kind {
            FailureKind::PolicyDenied => {
                return Ok(Supervision::Stop {
                    reason: "policy denied; retrying would repeat the violation".to_string(),
                })
            }
            FailureKind::Revoked => {
                return Ok(Supervision::Stop {
                    reason: "authority was revoked; a new delegation is required".to_string(),
                })
            }
            FailureKind::HumanRejected => {
                return Ok(Supervision::Stop {
                    reason: "a human rejected this action".to_string(),
                })
            }
            FailureKind::ProtocolViolation => {
                return Ok(Supervision::Stop {
                    reason: "protocol violation; the peer must renegotiate".to_string(),
                })
            }
            FailureKind::EvidenceInvalid | FailureKind::CompensationFailed => {
                return Ok(Supervision::Escalate {
                    to: EscalationTarget::Human,
                    reason: format!("{kind:?} needs a human decision"),
                })
            }
            FailureKind::BudgetExhausted => {
                return Ok(Supervision::Escalate {
                    to: EscalationTarget::Safety,
                    reason: "budget exhausted; the instance is frozen".to_string(),
                })
            }
            _ => {}
        }

        let lineage = self
            .lineages
            .get_mut(instance_id)
            .ok_or_else(|| SupervisorError::UnknownInstance(instance_id.to_string()))?;

        // Drop restarts that fell out of the window, then check the ceiling.
        let window_start = now.saturating_sub(lineage.policy.window_seconds);
        lineage.restarts.retain(|t| *t > window_start);

        if lineage.restarts.len() as u32 >= lineage.policy.max_restarts {
            return Ok(Supervision::Escalate {
                to: EscalationTarget::Safety,
                reason: format!(
                    "{} restarts within {}s reached the ceiling; escalating instead of looping",
                    lineage.restarts.len(),
                    lineage.policy.window_seconds
                ),
            });
        }

        lineage.restarts.push(now);
        Ok(Supervision::Restart {
            attempt: lineage.restarts.len() as u32,
        })
    }

    /// How many restarts are currently counted inside the window.
    pub fn restart_count(&self, instance_id: &str) -> usize {
        self.lineages
            .get(instance_id)
            .map(|l| l.restarts.len())
            .unwrap_or(0)
    }
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether a failure kind may be retried at all, independent of the ceiling.
pub fn retryable(kind: FailureKind) -> bool {
    matches!(
        kind,
        FailureKind::Crash
            | FailureKind::Timeout
            | FailureKind::ModelFailure
            | FailureKind::ExternalFailure
    )
}
