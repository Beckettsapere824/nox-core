//! T58: the status view must agree with the audit log. A view that reports a
//! revoked capability as usable is a false statement about authority.

use agentd::status::{
    build_status, build_trace, check_agreement, render_status, render_trace,
};
use safetyd::audit::{record_for, AuditLedger};
use safetyd::ledger::{BudgetVector, Ledger};
use safetyd::pipeline::{Decision, Stage};
use safetyd::registry::{path_cap, CapHandle, Registry};

struct H {
    registry: Registry,
    ledger: Ledger,
    handles: Vec<(CapHandle, String)>,
}

fn harness() -> H {
    let mut registry = Registry::new();
    let mut ledger = Ledger::new();
    let parent = registry.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/**"),
        2,
    );
    let child = registry
        .derive(
            &parent,
            "inst-thinking",
            "p-coding",
            Some("inst-coding"),
            path_cap("fs.write", "repo/src/**"),
        )
        .unwrap();
    ledger.open_root(
        "cap-0000000000000001",
        "p-thinking",
        BudgetVector::money(1_000),
    );
    H {
        registry,
        ledger,
        handles: vec![
            (parent, "inst-thinking".to_string()),
            (child, "inst-coding".to_string()),
        ],
    }
}

fn instances() -> Vec<(String, String, String)> {
    vec![
        (
            "inst-thinking".to_string(),
            "p-thinking".to_string(),
            "sess-t".to_string(),
        ),
        (
            "inst-coding".to_string(),
            "p-coding".to_string(),
            "sess-c".to_string(),
        ),
    ]
}

#[test]
fn a_live_capability_shows_as_usable() {
    let h = harness();
    let view = build_status(&h.registry, &h.ledger, &instances(), &h.handles, 0);
    let coding = view
        .instances
        .iter()
        .find(|i| i.instance_id == "inst-coding")
        .unwrap();
    assert_eq!(coding.capabilities.len(), 1);
    assert!(coding.capabilities[0].usable);
    assert_eq!(coding.capabilities[0].status, "Active");
}

#[test]
fn a_revoked_capability_shows_as_not_usable() {
    // T58 bug confirmation: the first view printed the stored status field, so
    // a revoked capability still read "Active".
    let mut h = harness();
    let parent = h.handles[0].0.clone();
    h.registry.revoke(&parent).unwrap();

    let view = build_status(&h.registry, &h.ledger, &instances(), &h.handles, 0);
    for instance in &view.instances {
        for cap in &instance.capabilities {
            assert!(!cap.usable, "{} must not be usable after revoke", cap.capability_id);
            assert_eq!(cap.status, "Revoked");
        }
    }
}

#[test]
fn the_view_disagrees_with_a_stale_audit_free_claim() {
    // If a view says usable while the audit records a revocation, the agreement
    // check must name it. This is the check CI should run.
    let mut h = harness();
    let parent = h.handles[0].0.clone();
    let revoked_id = h
        .registry
        .resolve_ignoring_status(&parent, "inst-thinking")
        .unwrap()
        .cap_id
        .clone();

    // Build the view BEFORE the revoke, then revoke, then compare: the view is
    // now stale and must be caught.
    let stale_view = build_status(&h.registry, &h.ledger, &instances(), &h.handles, 0);
    h.registry.revoke(&parent).unwrap();

    let mut audit = AuditLedger::new();
    let record = record_for(
        100,
        &Decision::Deny {
            stage: Stage::Capability,
            reason: "capability is Revoked".to_string(),
            invariant: Some("I3".to_string()),
        },
        "p-safety",
        "inst-thinking",
        Some(&revoked_id),
        "policy-1",
        None,
        None,
        "fs.write",
        "repo/**",
    );
    audit.append(record).unwrap();

    let disagreements = check_agreement(&stale_view, &audit);
    assert!(
        !disagreements.is_empty(),
        "a stale view claiming a revoked capability is usable must be caught"
    );
    assert!(disagreements[0].field.contains(&revoked_id));
    assert_eq!(disagreements[0].view_says, "usable");
    assert_eq!(disagreements[0].audit_says, "revoked");
}

#[test]
fn a_fresh_view_after_revocation_agrees_with_the_audit() {
    let mut h = harness();
    let parent = h.handles[0].0.clone();
    let revoked_id = h
        .registry
        .resolve_ignoring_status(&parent, "inst-thinking")
        .unwrap()
        .cap_id
        .clone();
    h.registry.revoke(&parent).unwrap();

    let view = build_status(&h.registry, &h.ledger, &instances(), &h.handles, 0);
    let mut audit = AuditLedger::new();
    audit
        .append(record_for(
            100,
            &Decision::Deny {
                stage: Stage::Capability,
                reason: "capability is Revoked".to_string(),
                invariant: Some("I3".to_string()),
            },
            "p-safety",
            "inst-thinking",
            Some(&revoked_id),
            "policy-1",
            None,
            None,
            "fs.write",
            "repo/**",
        ))
        .unwrap();

    assert!(
        check_agreement(&view, &audit).is_empty(),
        "a fresh view must agree with the audit"
    );
}

#[test]
fn the_trace_lists_audit_events_in_sequence() {
    let mut audit = AuditLedger::new();
    for (i, instance) in ["inst-thinking", "inst-coding", "inst-thinking"].iter().enumerate() {
        audit
            .append(record_for(
                100 + i as u64,
                &Decision::Allow {
                    stage: Stage::Lease,
                    reservation_id: None,
                    lease_id: format!("lease-{i}"),
                },
                "p-thinking",
                instance,
                Some("cap-1"),
                "policy-1",
                None,
                Some("sha256:profile"),
                "fs.write",
                "repo/src/**",
            ))
            .unwrap();
    }

    let trace = build_trace(&audit, None);
    assert_eq!(trace.entries.len(), 3);
    let seqs: Vec<u64> = trace.entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3], "trace must be in sequence order");
    assert!(trace.entries.iter().all(|e| e.decision == "allow"));

    // Filtering by instance keeps only that instance's events.
    let filtered = build_trace(&audit, Some("inst-coding"));
    assert_eq!(filtered.entries.len(), 1);
    assert_eq!(filtered.entries[0].instance_id, "inst-coding");
}

#[test]
fn rendering_is_stable_and_names_the_fields() {
    let h = harness();
    let view = build_status(&h.registry, &h.ledger, &instances(), &h.handles, 2);
    let first = render_status(&view);
    let second = render_status(&view);
    assert_eq!(first, second, "rendering must be deterministic");
    assert!(first.contains("INSTANCES"));
    assert!(first.contains("BUDGETS"));
    assert!(first.contains("PENDING APPROVALS: 2"));
    assert!(first.contains("inst-coding"));

    let mut audit = AuditLedger::new();
    audit
        .append(record_for(
            100,
            &Decision::Deny {
                stage: Stage::Policy,
                reason: "policy did not permit this action".to_string(),
                invariant: None,
            },
            "p-thinking",
            "inst-thinking",
            None,
            "policy-1",
            None,
            None,
            "fs.write",
            "repo/**",
        ))
        .unwrap();
    let trace = build_trace(&audit, None);
    let text = render_trace(&trace);
    assert!(text.contains("deny"));
    assert!(text.contains("policy"));
}

#[test]
fn the_budget_view_reports_committed_and_available_separately() {
    let mut h = harness();
    let res = h
        .ledger
        .reserve("cap-0000000000000001", BudgetVector::money(300), "k1")
        .unwrap();
    h.ledger
        .commit(&res.reservation_id, BudgetVector::money(200))
        .unwrap();

    let view = build_status(&h.registry, &h.ledger, &instances(), &h.handles, 0);
    let budget = view
        .budgets
        .iter()
        .find(|b| b.account_id == "cap-0000000000000001")
        .expect("budget row");
    assert_eq!(budget.money_committed, 200);
    assert_eq!(budget.money_available, 800);
}

#[test]
fn an_unresolvable_handle_is_shown_as_unknown_not_usable() {
    let h = harness();
    let fake = CapHandle::from_string_for_test("h-does-not-exist");
    let handles = vec![(fake, "inst-thinking".to_string())];
    let view = build_status(&h.registry, &h.ledger, &instances(), &handles, 0);
    let thinking = view
        .instances
        .iter()
        .find(|i| i.instance_id == "inst-thinking")
        .unwrap();
    assert_eq!(thinking.capabilities.len(), 1);
    assert!(!thinking.capabilities[0].usable);
    assert_eq!(thinking.capabilities[0].status, "Unknown");
}
