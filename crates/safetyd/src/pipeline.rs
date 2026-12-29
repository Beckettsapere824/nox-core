//! The authorization decision pipeline (design/03 §5.3).
//!
//! Fixed order, first failure denies:
//!   1. caller identity and instance state
//!   2. capability handle: mapping, subject binding, status, epoch
//!   3. resource/action inside the capability
//!   4. constraints and provenance
//!   5. Cedar policy (default deny, forbid wins)
//!   6. budget reserve
//!   7. human approval bound to the argument digest
//!   8. enforcement lease
//!
//! The order is load-bearing: a policy denial must not debit the budget, and a
//! budget denial must not issue a lease. Every denial names the stage and the
//! invariant it protects, so the audit can answer "why" without re-running.

use nox_lang::capability::{includes, Capability, Constraint, InclusionError};
use nox_lang::taint::{check_sink, Provenance, Sink, SinkDecision};
use crate::ledger::{BudgetVector, Ledger, LedgerError};
use crate::registry::{CapHandle, CapRecord, CapStatus, Registry, RegistryError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Identity,
    Capability,
    Resource,
    Constraints,
    Policy,
    Approval,
    Budget,
    Lease,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Identity => "identity",
            Stage::Capability => "capability",
            Stage::Resource => "resource",
            Stage::Constraints => "constraints",
            Stage::Policy => "policy",
            Stage::Approval => "approval",
            Stage::Budget => "budget",
            Stage::Lease => "lease",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    Allow {
        stage: Stage,
        reservation_id: Option<String>,
        lease_id: String,
    },
    Deny {
        stage: Stage,
        reason: String,
        invariant: Option<String>,
    },
    NeedsHuman {
        stage: Stage,
        reason: String,
        action_digest: String,
    },
}

impl Decision {
    pub fn stage(&self) -> Stage {
        match self {
            Decision::Allow { stage, .. }
            | Decision::Deny { stage, .. }
            | Decision::NeedsHuman { stage, .. } => *stage,
        }
    }

    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }
}

/// One authorization request.
pub struct AuthRequest<'a> {
    pub caller_instance: &'a str,
    pub handle: &'a CapHandle,
    pub resource: &'a str,
    pub action: &'a str,
    pub constraints: Vec<Constraint>,
    pub provenance: Provenance,
    pub sink: Option<Sink>,
    pub sink_value: &'a str,
    /// Cedar policy source for stage 5. Empty means "nothing permits it".
    pub cedar: &'a str,
    pub cedar_action: &'a str,
    pub cedar_resource: &'a str,
    pub estimate: Option<BudgetVector>,
    pub idempotency_key: &'a str,
    pub action_digest: &'a str,
    pub requires_approval: bool,
}

/// A source of human approvals. T47 supplies the token-bound implementation;
/// the pipeline only needs to ask whether this exact action digest is approved.
pub type ApprovalCheck<'a> = &'a dyn Fn(&str) -> bool;

pub struct Pipeline<'a> {
    pub registry: &'a Registry,
    pub ledger: &'a mut Ledger,
    pub approved: ApprovalCheck<'a>,
    pub next_lease: &'a mut u64,
}

impl<'a> Pipeline<'a> {
    pub fn authorize(&mut self, req: &AuthRequest<'_>) -> Decision {
        // 1. Identity.
        if req.caller_instance.is_empty() {
            return deny(Stage::Identity, "empty caller instance", Some("I1"));
        }

        // 2. Capability handle: mapping, subject binding, status.
        let record = match self.registry.resolve(req.handle, req.caller_instance) {
            Ok(r) => r.clone(),
            Err(err) => return deny_capability(err),
        };

        // 3. Resource and action inside the capability.
        if let Err(e) = action_covered(&record, req.resource, req.action, &req.constraints) {
            return deny(
                Stage::Resource,
                format!("not covered by the capability: {}", e.witness()),
                Some("I1"),
            );
        }

        // 4. Constraints and provenance.
        if let Some(sink) = req.sink {
            match check_sink(sink, req.sink_value, &req.provenance) {
                SinkDecision::Allow => {}
                SinkDecision::Deny { .. } => {
                    return deny(
                        Stage::Constraints,
                        format!("untrusted value reaches a {} sink", sink.as_str()),
                        Some("I4"),
                    )
                }
                SinkDecision::NeedsHuman { .. } => {
                    return Decision::NeedsHuman {
                        stage: Stage::Constraints,
                        reason: format!("untrusted value reaches a {} sink", sink.as_str()),
                        action_digest: req.action_digest.to_string(),
                    }
                }
            }
        }

        // 5. Cedar policy. Default deny: an empty policy permits nothing.
        match nox_policy::decide(
            req.cedar,
            r#"Nox::Principal::"thinking""#,
            req.cedar_action,
            req.cedar_resource,
        ) {
            Ok(true) => {}
            Ok(false) => return deny(Stage::Policy, "policy did not permit this action", None),
            Err(e) => {
                return deny(Stage::Policy, format!("policy evaluation failed: {e:?}"), None)
            }
        }

        // 6. Budget reserve. Only reached after policy allowed, so a denial
        //    never debits the ledger.
        let reservation_id = match req.estimate {
            Some(estimate) => {
                let account = record
                    .budget_account_id
                    .clone()
                    .unwrap_or_else(|| record.cap_id.clone());
                match self.ledger.reserve(&account, estimate, req.idempotency_key) {
                    Ok(res) => Some(res.reservation_id),
                    Err(LedgerError::BudgetExceeded { dimension, .. }) => {
                        return deny(
                            Stage::Budget,
                            format!("budget exhausted on {dimension}"),
                            Some("I2"),
                        )
                    }
                    Err(LedgerError::AccountNotActive { status, .. }) => {
                        return deny(
                            Stage::Budget,
                            format!("budget account is {status:?}"),
                            Some("I2"),
                        )
                    }
                    Err(e) => {
                        return deny(Stage::Budget, format!("ledger error: {e:?}"), Some("I2"))
                    }
                }
            }
            None => None,
        };

        // 7. Human approval, bound to this exact action digest. Checked after
        //    the budget so a pending approval does not hold a reservation for
        //    an action nobody approved; the hold is released on this path.
        if req.requires_approval && !(self.approved)(req.action_digest) {
            if let Some(id) = &reservation_id {
                let _ = self.ledger.release(id, "approval pending");
            }
            return Decision::NeedsHuman {
                stage: Stage::Approval,
                reason: "action requires human approval".to_string(),
                action_digest: req.action_digest.to_string(),
            };
        }

        // 8. Lease.
        *self.next_lease += 1;
        let lease_id = format!("lease-{:016x}", *self.next_lease);
        Decision::Allow {
            stage: Stage::Lease,
            reservation_id,
            lease_id,
        }
    }
}

fn deny(stage: Stage, reason: impl Into<String>, invariant: Option<&str>) -> Decision {
    Decision::Deny {
        stage,
        reason: reason.into(),
        invariant: invariant.map(str::to_string),
    }
}

fn deny_capability(err: RegistryError) -> Decision {
    let (reason, invariant) = match &err {
        RegistryError::NotUsable(status) => {
            let inv = if *status == CapStatus::Revoked {
                "I3"
            } else {
                "I1"
            };
            (format!("capability is {status:?}"), Some(inv))
        }
        RegistryError::HandleNotBoundToSubject { .. } => {
            ("handle is bound to another instance".to_string(), Some("I1"))
        }
        RegistryError::UnknownHandle => ("unknown capability handle".to_string(), Some("I1")),
        other => (format!("{other:?}"), Some("I1")),
    };
    Decision::Deny {
        stage: Stage::Capability,
        reason,
        invariant: invariant.map(str::to_string),
    }
}

fn action_covered(
    record: &CapRecord,
    resource: &str,
    action: &str,
    constraints: &[Constraint],
) -> Result<(), InclusionError> {
    let requested = Capability::new(resource, vec![action.to_string()], constraints.to_vec());
    includes(&record.capability, &requested)
}
