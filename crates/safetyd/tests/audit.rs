//! T50: every decision is audited, and a revocation freezes the running scope.
//! The audit answers "why was this denied" without re-running the pipeline.

use safetyd::audit::{
    apply_revocation, record_for, AuditDecision, AuditLedger, RevocationRequest, Scope, ScopeTable,
};
use safetyd::ledger::{BudgetVector, Ledger};
use safetyd::pipeline::{AuthRequest, Decision, Pipeline, Stage};
use safetyd::registry::{path_cap, CapHandle, Registry};
use nox_lang::capability::Constraint;
use nox_lang::taint::Provenance;

const PERMIT: &str = r#"permit(principal, action == Action::"fs_write", resource == Nox::Resource::"path:repo/src/**");"#;

struct H {
    registry: Registry,
    ledger: Ledger,
    handle: CapHandle,
    next_lease: u64,
}

fn harness() -> H {
    let mut registry = Registry::new();
    let mut ledger = Ledger::new();
    let handle = registry.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/src/**"),
        2,
    );
    ledger.open_root("cap-0000000000000001", "p-thinking", BudgetVector::money(1_000));
    H {
        registry,
        ledger,
        handle,
        next_lease: 0,
    }
}

fn req<'a>(handle: &'a CapHandle, cedar: &'a str) -> AuthRequest<'a> {
    AuthRequest {
        caller_instance: "inst-thinking",
        handle,
        resource: "fs.write",
        action: "write",
        constraints: vec![Constraint::Path("repo/src/**".to_string())],
        provenance: Provenance::trusted(),
        sink: None,
        sink_value: "",
        cedar,
        cedar_action: r#"Action::"fs_write""#,
        cedar_resource: r#"Nox::Resource::"path:repo/src/**""#,
        estimate: None,
        idempotency_key: "k1",
        action_digest: "sha256:abc",
        requires_approval: false,
    }
}

#[test]
fn allow_and_deny_are_both_audited_with_profile_and_policy() {
    let mut h = harness();
    let approved = |_: &str| false;
    let mut audit = AuditLedger::new();

    // One allow.
    let decision = {
        let mut pipeline = Pipeline {
            registry: &h.registry,
            ledger: &mut h.ledger,
            approved: &approved,
            next_lease: &mut h.next_lease,
        };
        pipeline.authorize(&req(&h.handle, PERMIT))
    };
    assert!(decision.is_allowed());
    let record = record_for(
        100,
        &decision,
        "p-thinking",
        "inst-thinking",
        Some("cap-0000000000000001"),
        "policy-1",
        Some("cap-0000000000000001"),
        Some("sha256:profile"),
        "fs.write",
        "repo/src/**",
    );
    audit.append(record).unwrap();

    // One deny: empty policy.
    let decision = {
        let mut pipeline = Pipeline {
            registry: &h.registry,
            ledger: &mut h.ledger,
            approved: &approved,
            next_lease: &mut h.next_lease,
        };
        pipeline.authorize(&req(&h.handle, ""))
    };
    assert_eq!(decision.stage(), Stage::Policy);
    let record = record_for(
        101,
        &decision,
        "p-thinking",
        "inst-thinking",
        Some("cap-0000000000000001"),
        "policy-1",
        None,
        Some("sha256:profile"),
        "fs.write",
        "repo/src/**",
    );
    audit.append(record).unwrap();

    assert_eq!(audit.len(), 2);
    let last = audit.last_denial_for("inst-thinking").expect("denial recorded");
    assert_eq!(last.stage, "policy");
    assert_eq!(last.decision, AuditDecision::Deny);
    assert_eq!(last.profile_digest.as_deref(), Some("sha256:profile"));
    assert_eq!(last.policy_version, "policy-1");

    // The allow record carries the lease and reservation ids.
    let allow = audit
        .records()
        .iter()
        .find(|r| r.decision == AuditDecision::Allow)
        .expect("allow record");
    assert!(allow.detail.contains("lease"));
}

#[test]
fn unwritable_audit_refuses_the_action() {
    // The write-before-act rule: if the ledger cannot record, nothing runs.
    let mut audit = AuditLedger::new();
    audit.fail_writes();
    let record = record_for(
        1,
        &Decision::Deny {
            stage: Stage::Policy,
            reason: "x".to_string(),
            invariant: None,
        },
        "p",
        "i",
        None,
        "policy-1",
        None,
        None,
        "a",
        "r",
    );
    assert!(audit.append(record).is_err());
    assert_eq!(audit.len(), 0, "a refused write must not appear as a record");
}

#[test]
fn revocation_freezes_the_running_scope_and_audits_it() {
    let mut audit = AuditLedger::new();
    let mut scopes = ScopeTable::new();
    scopes.insert(Scope {
        instance_id: "inst-coding".to_string(),
        unit: "nox-worker-1".to_string(),
        pid: Some(4242),
        frozen: false,
    });

    let effect = apply_revocation(
        &mut audit,
        &mut scopes,
        &RevocationRequest {
            at: 100,
            instance_id: "inst-coding".to_string(),
            capability_id: "cap-0000000000000002".to_string(),
            epoch: 2,
            revoked_children: 3,
            kill: false,
        },
    )
    .expect("revocation applied");

    assert!(effect.scope_frozen);
    assert!(!effect.scope_killed);
    assert_eq!(effect.revoked_children, 3);
    assert!(scopes.get("inst-coding").unwrap().frozen);

    // Two records: the revoke and the freeze.
    assert_eq!(audit.len(), 2);
    let kinds: Vec<_> = audit.records().iter().map(|r| r.decision).collect();
    assert_eq!(kinds, vec![AuditDecision::Revoke, AuditDecision::Freeze]);
    let revoke = &audit.records()[0];
    assert_eq!(revoke.invariant.as_deref(), Some("I3"));
    assert!(revoke.detail.contains("epoch 2"));
    assert!(revoke.detail.contains("3 descendants"));
}

#[test]
fn kill_removes_the_scope_and_records_it() {
    let mut audit = AuditLedger::new();
    let mut scopes = ScopeTable::new();
    scopes.insert(Scope {
        instance_id: "inst-coding".to_string(),
        unit: "nox-worker-1".to_string(),
        pid: Some(4242),
        frozen: false,
    });
    let effect = apply_revocation(
        &mut audit,
        &mut scopes,
        &RevocationRequest {
            at: 200,
            instance_id: "inst-coding".to_string(),
            capability_id: "cap-0000000000000002".to_string(),
            epoch: 3,
            revoked_children: 1,
            kill: true,
        },
    )
    .unwrap();
    assert!(effect.scope_killed);
    assert!(scopes.get("inst-coding").is_none(), "killed scope is gone");
    assert_eq!(
        audit.records().last().unwrap().decision,
        AuditDecision::Kill
    );
}

#[test]
fn revocation_with_no_scope_still_records() {
    let mut audit = AuditLedger::new();
    let mut scopes = ScopeTable::new();
    let effect = apply_revocation(
        &mut audit,
        &mut scopes,
        &RevocationRequest {
            at: 300,
            instance_id: "inst-gone".to_string(),
            capability_id: "cap-0000000000000003".to_string(),
            epoch: 1,
            revoked_children: 0,
            kill: false,
        },
    )
    .unwrap();
    assert!(!effect.scope_frozen && !effect.scope_killed);
    assert_eq!(audit.len(), 1);
    assert!(audit.records()[0].detail.contains("scope absent"));
}

#[test]
fn failed_audit_stops_the_freeze() {
    // If the ledger refuses, the scope must not be frozen: the system cannot
    // act without a record.
    let mut audit = AuditLedger::new();
    audit.fail_writes();
    let mut scopes = ScopeTable::new();
    scopes.insert(Scope {
        instance_id: "inst-coding".to_string(),
        unit: "nox-worker-1".to_string(),
        pid: Some(4242),
        frozen: false,
    });
    assert!(apply_revocation(
        &mut audit,
        &mut scopes,
        &RevocationRequest {
            at: 400,
            instance_id: "inst-coding".to_string(),
            capability_id: "cap-1".to_string(),
            epoch: 2,
            revoked_children: 1,
            kill: false,
        },
    )
    .is_err());
    assert!(
        !scopes.get("inst-coding").unwrap().frozen,
        "no freeze may happen without an audit record"
    );
}

#[test]
fn audit_answers_why_a_capability_was_denied() {
    let mut audit = AuditLedger::new();
    let record = record_for(
        10,
        &Decision::Deny {
            stage: Stage::Budget,
            reason: "budget exhausted on money".to_string(),
            invariant: Some("I2".to_string()),
        },
        "p-thinking",
        "inst-thinking",
        Some("cap-0000000000000009"),
        "policy-7",
        Some("acct-3"),
        Some("sha256:profile"),
        "model.call",
        "tier:strong",
    );
    audit.append(record).unwrap();
    let found = audit.for_capability("cap-0000000000000009");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].stage, "budget");
    assert_eq!(found[0].invariant.as_deref(), Some("I2"));
    assert_eq!(found[0].budget_account_id.as_deref(), Some("acct-3"));
}
