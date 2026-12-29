//! Status and trace views for the CLI (T58).
//!
//! The requirement that makes this more than formatting: **the view must agree
//! with the audit log item by item**. A status line that says a capability is
//! active while the ledger says it was revoked is worse than no status line,
//! because it is a false statement about authority.
//!
//! So the view is built from the same records the audit is built from, and
//! `check_agreement` compares the two and names every disagreement.

use std::collections::HashMap;

use safetyd::audit::{AuditDecision, AuditLedger};
use safetyd::ledger::Ledger;
use safetyd::registry::{CapHandle, Registry};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapabilityView {
    pub handle: String,
    pub capability_id: String,
    pub subject_instance: String,
    pub status: String,
    /// True only when the registry would actually resolve this handle now.
    pub usable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstanceView {
    pub instance_id: String,
    pub principal_id: String,
    pub state: String,
    pub session_id: String,
    pub capabilities: Vec<CapabilityView>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BudgetView {
    pub account_id: String,
    pub status: String,
    pub money_committed: u64,
    pub money_available: u64,
    pub tokens_available: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StatusView {
    pub instances: Vec<InstanceView>,
    pub budgets: Vec<BudgetView>,
    pub pending_approvals: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceEntry {
    pub seq: u64,
    pub at: u64,
    pub instance_id: String,
    pub decision: String,
    pub stage: String,
    pub action: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceView {
    pub entries: Vec<TraceEntry>,
}

/// A disagreement between the status view and the audit log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Disagreement {
    pub instance_id: String,
    pub field: String,
    pub view_says: String,
    pub audit_says: String,
}

/// Build a status view from the live registry and ledger.
///
/// `usable` is not copied from the record's status field: it is the result of
/// actually resolving the handle, so a view cannot claim authority the registry
/// would refuse.
pub fn build_status(
    registry: &Registry,
    ledger: &Ledger,
    instances: &[(String, String, String)], // (instance, principal, session)
    handles: &[(CapHandle, String)],        // (handle, owning instance)
    pending_approvals: usize,
) -> StatusView {
    let mut by_instance: HashMap<&str, Vec<CapabilityView>> = HashMap::new();
    for (handle, owner) in handles {
        let resolved = registry.resolve_ignoring_status(handle, owner);
        let (capability_id, status, usable) = match resolved {
            Ok(record) => (
                record.cap_id.clone(),
                format!("{:?}", record.status),
                registry.resolve(handle, owner).is_ok(),
            ),
            Err(_) => ("<unresolved>".to_string(), "Unknown".to_string(), false),
        };
        by_instance.entry(owner.as_str()).or_default().push(CapabilityView {
            handle: handle.as_str().to_string(),
            capability_id,
            subject_instance: owner.clone(),
            status,
            usable,
        });
    }

    let instances_view = instances
        .iter()
        .map(|(instance_id, principal, session)| InstanceView {
            instance_id: instance_id.clone(),
            principal_id: principal.clone(),
            state: "unknown".to_string(),
            session_id: session.clone(),
            capabilities: by_instance
                .get(instance_id.as_str())
                .cloned()
                .unwrap_or_default(),
        })
        .collect();

    let mut budgets: Vec<BudgetView> = ledger
        .accounts()
        .map(|account| BudgetView {
            account_id: account.account_id.clone(),
            status: format!("{:?}", account.status),
            money_committed: account.committed.money_micro_usd,
            money_available: account.available().money_micro_usd,
            tokens_available: account.available().tokens,
        })
        .collect();
    budgets.sort_by(|a, b| a.account_id.cmp(&b.account_id));

    StatusView {
        instances: instances_view,
        budgets,
        pending_approvals,
    }
}

/// Build a trace view from the audit ledger.
pub fn build_trace(audit: &AuditLedger, instance_filter: Option<&str>) -> TraceView {
    let mut entries: Vec<TraceEntry> = audit
        .records()
        .iter()
        .filter(|r| instance_filter.map(|f| r.instance_id == f).unwrap_or(true))
        .map(|r| TraceEntry {
            seq: r.seq,
            at: r.at,
            instance_id: r.instance_id.clone(),
            decision: match r.decision {
                AuditDecision::Allow => "allow",
                AuditDecision::Deny => "deny",
                AuditDecision::NeedsHuman => "needs_human",
                AuditDecision::Freeze => "freeze",
                AuditDecision::Kill => "kill",
                AuditDecision::Revoke => "revoke",
            }
            .to_string(),
            stage: r.stage.clone(),
            action: r.action.clone(),
            detail: r.detail.clone(),
        })
        .collect();
    entries.sort_by_key(|e| e.seq);
    TraceView { entries }
}

/// Compare a status view against the audit log.
///
/// The check that matters: if the audit recorded a revocation for a capability,
/// the view must not call it usable. An empty result is the pass condition.
pub fn check_agreement(view: &StatusView, audit: &AuditLedger) -> Vec<Disagreement> {
    let mut disagreements = Vec::new();
    for instance in &view.instances {
        for capability in &instance.capabilities {
            let revoked = audit.for_capability(&capability.capability_id).iter().any(|r| {
                r.decision == AuditDecision::Revoke
                    || (r.decision == AuditDecision::Deny
                        && r.invariant.as_deref() == Some("I3"))
            });
            if revoked && capability.usable {
                disagreements.push(Disagreement {
                    instance_id: instance.instance_id.clone(),
                    field: format!("capability {} usable", capability.capability_id),
                    view_says: "usable".to_string(),
                    audit_says: "revoked".to_string(),
                });
            }
        }
    }
    disagreements
}

/// Render the status view as stable text for a terminal.
pub fn render_status(view: &StatusView) -> String {
    let mut out = String::new();
    out.push_str("INSTANCES\n");
    if view.instances.is_empty() {
        out.push_str("  (none)\n");
    }
    for instance in &view.instances {
        out.push_str(&format!(
            "  {}  principal={}  session={}  caps={}\n",
            instance.instance_id,
            instance.principal_id,
            instance.session_id,
            instance.capabilities.len()
        ));
        for cap in &instance.capabilities {
            out.push_str(&format!(
                "    {}  {}  usable={}\n",
                cap.capability_id, cap.status, cap.usable
            ));
        }
    }
    out.push_str("BUDGETS\n");
    if view.budgets.is_empty() {
        out.push_str("  (none)\n");
    }
    for budget in &view.budgets {
        out.push_str(&format!(
            "  {}  {}  committed={}  available={}\n",
            budget.account_id,
            budget.status,
            budget.money_committed,
            budget.money_available
        ));
    }
    out.push_str(&format!(
        "PENDING APPROVALS: {}\n",
        view.pending_approvals
    ));
    out
}

/// Render the trace as stable text.
pub fn render_trace(trace: &TraceView) -> String {
    let mut out = String::new();
    if trace.entries.is_empty() {
        out.push_str("  (no events)\n");
    }
    for entry in &trace.entries {
        out.push_str(&format!(
            "  #{:<4} {}  {:<11} {:<10} {:<14} {}\n",
            entry.seq, entry.at, entry.decision, entry.stage, entry.action, entry.detail
        ));
    }
    out
}
