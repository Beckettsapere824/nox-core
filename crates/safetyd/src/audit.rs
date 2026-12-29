//! Audit ledger and freeze/kill (design/03 §5.4, T50).
//!
//! Every authorization decision is written before it takes effect: allow and
//! deny both record the principal, instance, capability, policy, budget and
//! profile digest. If the audit cannot be written, the consequential effect is
//! refused — there is no "do it now, log it later".
//!
//! Freeze and kill are also ledger operations: a revoked capability freezes the
//! running scope and the audit answers "who decided, when, on what evidence".

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::pipeline::Decision;
use crate::registry::CapStatus;

/// One audit record. Field names are the audit ABI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub at: u64,
    pub decision: AuditDecision,
    pub principal_id: String,
    pub instance_id: String,
    pub capability_id: Option<String>,
    pub policy_version: String,
    pub budget_account_id: Option<String>,
    pub reservation_id: Option<String>,
    pub profile_digest: Option<String>,
    pub action: String,
    pub resource: String,
    pub stage: String,
    pub invariant: Option<String>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
    NeedsHuman,
    Freeze,
    Kill,
    Revoke,
}

/// Append-only in-memory ledger for the 48h slice. memoryd replaces the storage
/// in T59; the record shape and the write-before-act rule stay.
#[derive(Clone, Debug, Default)]
pub struct AuditLedger {
    records: Vec<AuditRecord>,
    next_seq: u64,
    /// Set when a write failed, so the daemon can enter safe mode.
    write_failed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditError {
    /// The record could not be persisted; the caller must refuse the action.
    WriteFailed(String),
}

impl AuditLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a record. A failure here is fatal for the action, not a warning.
    pub fn append(&mut self, mut record: AuditRecord) -> Result<&AuditRecord, AuditError> {
        if self.write_failed {
            return Err(AuditError::WriteFailed(
                "audit is in safe mode after an earlier write failure".to_string(),
            ));
        }
        self.next_seq += 1;
        record.seq = self.next_seq;
        self.records.push(record);
        Ok(self.records.last().expect("just pushed"))
    }

    /// Simulate a storage failure, so the "refuse when audit is unwritable"
    /// path is testable.
    pub fn fail_writes(&mut self) {
        self.write_failed = true;
    }

    pub fn clear_failure(&mut self) {
        self.write_failed = false;
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Why was this instance's last action denied? Answers the audit question
    /// without re-running the pipeline.
    pub fn last_denial_for(&self, instance_id: &str) -> Option<&AuditRecord> {
        self.records
            .iter()
            .rev()
            .find(|r| r.instance_id == instance_id && r.decision == AuditDecision::Deny)
    }

    /// Every record that names this capability, in order.
    pub fn for_capability(&self, capability_id: &str) -> Vec<&AuditRecord> {
        self.records
            .iter()
            .filter(|r| r.capability_id.as_deref() == Some(capability_id))
            .collect()
    }
}

/// Build an audit record from a pipeline decision.
#[allow(clippy::too_many_arguments)]
pub fn record_for(
    at: u64,
    decision: &Decision,
    principal: &str,
    instance: &str,
    capability_id: Option<&str>,
    policy_version: &str,
    budget_account_id: Option<&str>,
    profile_digest: Option<&str>,
    action: &str,
    resource: &str,
) -> AuditRecord {
    let (kind, stage, invariant, detail, reservation_id) = match decision {
        Decision::Allow {
            stage,
            reservation_id,
            lease_id,
        } => (
            AuditDecision::Allow,
            stage.as_str().to_string(),
            None,
            format!("lease {lease_id}"),
            reservation_id.clone(),
        ),
        Decision::Deny {
            stage,
            reason,
            invariant,
        } => (
            AuditDecision::Deny,
            stage.as_str().to_string(),
            invariant.clone(),
            reason.clone(),
            None,
        ),
        Decision::NeedsHuman {
            stage,
            reason,
            action_digest,
        } => (
            AuditDecision::NeedsHuman,
            stage.as_str().to_string(),
            None,
            format!("{reason} (digest {action_digest})"),
            None,
        ),
    };
    AuditRecord {
        seq: 0,
        at,
        decision: kind,
        principal_id: principal.to_string(),
        instance_id: instance.to_string(),
        capability_id: capability_id.map(str::to_string),
        policy_version: policy_version.to_string(),
        budget_account_id: budget_account_id.map(str::to_string),
        reservation_id,
        profile_digest: profile_digest.map(str::to_string),
        action: action.to_string(),
        resource: resource.to_string(),
        stage,
        invariant,
        detail,
    }
}

/// A running worker's OS-level handle, so it can be frozen or killed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scope {
    pub instance_id: String,
    pub unit: String,
    pub pid: Option<i32>,
    pub frozen: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ScopeTable {
    scopes: HashMap<String, Scope>,
}

impl ScopeTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, scope: Scope) {
        self.scopes.insert(scope.instance_id.clone(), scope);
    }

    pub fn get(&self, instance_id: &str) -> Option<&Scope> {
        self.scopes.get(instance_id)
    }

    pub fn mark_frozen(&mut self, instance_id: &str) -> Option<&Scope> {
        let scope = self.scopes.get_mut(instance_id)?;
        scope.frozen = true;
        Some(scope)
    }

    pub fn remove(&mut self, instance_id: &str) -> Option<Scope> {
        self.scopes.remove(instance_id)
    }

    pub fn len(&self) -> usize {
        self.scopes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }
}

/// What a revocation did to the OS.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevocationEffect {
    pub capability_id: String,
    pub revoked_children: usize,
    pub scope_frozen: bool,
    pub scope_killed: bool,
    pub epoch: u64,
}

/// A revocation to apply: the capability, its epoch, and what the OS should do.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationRequest {
    pub at: u64,
    pub instance_id: String,
    pub capability_id: String,
    pub epoch: u64,
    pub revoked_children: usize,
    pub kill: bool,
}

/// Turn a revocation into an OS action and an audit pair.
///
/// The record is written first; if the audit refuses, nothing is frozen or
/// killed and the caller sees the error.
pub fn apply_revocation(
    ledger: &mut AuditLedger,
    scopes: &mut ScopeTable,
    request: &RevocationRequest,
) -> Result<RevocationEffect, AuditError> {
    let instance_id = request.instance_id.as_str();
    let capability_id = request.capability_id.as_str();
    let at = request.at;
    let epoch = request.epoch;
    let revoked_children = request.revoked_children;
    let kill = request.kill;
    let scope = scopes.get(instance_id).cloned();
    let record = AuditRecord {
        seq: 0,
        at,
        decision: AuditDecision::Revoke,
        principal_id: "p-safety".to_string(),
        instance_id: instance_id.to_string(),
        capability_id: Some(capability_id.to_string()),
        policy_version: "policy-1".to_string(),
        budget_account_id: None,
        reservation_id: None,
        profile_digest: None,
        action: "revoke".to_string(),
        resource: capability_id.to_string(),
        stage: "revocation".to_string(),
        invariant: Some("I3".to_string()),
        detail: format!(
            "epoch {epoch}; {revoked_children} descendants; scope {}",
            if scope.is_some() { "present" } else { "absent" }
        ),
    };
    ledger.append(record)?;

    let mut scope_frozen = false;
    let mut scope_killed = false;
    if scope.is_some() {
        if kill {
            scopes.remove(instance_id);
            scope_killed = true;
        } else {
            scopes.mark_frozen(instance_id);
            scope_frozen = true;
        }
        let outcome = AuditRecord {
            seq: 0,
            at,
            decision: if kill {
                AuditDecision::Kill
            } else {
                AuditDecision::Freeze
            },
            principal_id: "p-safety".to_string(),
            instance_id: instance_id.to_string(),
            capability_id: Some(capability_id.to_string()),
            policy_version: "policy-1".to_string(),
            budget_account_id: None,
            reservation_id: None,
            profile_digest: None,
            action: if kill { "kill_scope" } else { "freeze_scope" }.to_string(),
            resource: instance_id.to_string(),
            stage: "revocation".to_string(),
            invariant: Some("I3".to_string()),
            detail: if kill {
                "scope killed".to_string()
            } else {
                "scope frozen".to_string()
            },
        };
        // A failed freeze audit is not silent: the effect already happened, so
        // the record must be retried by the daemon, and the caller is told.
        ledger.append(outcome)?;
    }

    Ok(RevocationEffect {
        capability_id: capability_id.to_string(),
        revoked_children,
        scope_frozen,
        scope_killed,
        epoch,
    })
}

/// Status of a capability after revocation, for the audit trail.
pub fn status_after_revoke() -> CapStatus {
    CapStatus::Revoked
}
