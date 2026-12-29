use safetyd::ledger::{BudgetVector, Ledger, LedgerError};
use safetyd::pipeline::{AuthRequest, Decision, Pipeline, Stage};
use safetyd::registry::{path_cap, CapHandle, Registry};
use nox_lang::capability::Constraint;
use nox_lang::taint::{Origin, Provenance, Sink};

const PERMIT_FS_WRITE: &str = r#"permit(principal, action == Action::"fs_write", resource == Nox::Resource::"path:repo/src/**");"#;

struct Harness {
    registry: Registry,
    ledger: Ledger,
    handle: CapHandle,
    next_lease: u64,
}

fn harness(money: u64) -> Harness {
    let mut registry = Registry::new();
    let mut ledger = Ledger::new();
    let handle = registry.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/src/**"),
        2,
    );
    let account = registry.record("cap-0000000000000001").unwrap().cap_id.clone();
    ledger.open_root(&account, "p-thinking", BudgetVector::money(money));
    Harness {
        registry,
        ledger,
        handle,
        next_lease: 0,
    }
}

fn request<'a>(
    handle: &'a CapHandle,
    cedar: &'a str,
    estimate: Option<BudgetVector>,
) -> AuthRequest<'a> {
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
        estimate,
        idempotency_key: "idem-1",
        action_digest: "sha256:abc",
        requires_approval: false,
    }
}

#[test]
fn full_pipeline_allows_and_issues_a_lease() {
    let mut h = harness(1_000);
    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let req = request(&h.handle, PERMIT_FS_WRITE, Some(BudgetVector::money(100)));
    let decision = pipeline.authorize(&req);
    match decision {
        Decision::Allow {
            stage,
            reservation_id,
            lease_id,
        } => {
            assert_eq!(stage, Stage::Lease);
            assert!(reservation_id.is_some());
            assert!(lease_id.starts_with("lease-"));
        }
        other => panic!("expected allow, got {other:?}"),
    }
}

#[test]
fn policy_denial_does_not_debit_the_budget() {
    // The order is the point: stage 5 before stage 6.
    let mut h = harness(1_000);
    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    // Empty policy: default deny.
    let req = request(&h.handle, "", Some(BudgetVector::money(100)));
    let decision = pipeline.authorize(&req);
    assert_eq!(
        decision,
        Decision::Deny {
            stage: Stage::Policy,
            reason: "policy did not permit this action".to_string(),
            invariant: None,
        }
    );
    // Nothing was reserved.
    let record = h.registry.record("cap-0000000000000001").unwrap();
    let account = h.ledger.account(&record.cap_id).unwrap();
    assert_eq!(account.reserved.money_micro_usd, 0);
    assert_eq!(account.available().money_micro_usd, 1_000);
}

#[test]
fn budget_denial_happens_before_a_lease() {
    let mut h = harness(50);
    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let req = request(&h.handle, PERMIT_FS_WRITE, Some(BudgetVector::money(500)));
    let decision = pipeline.authorize(&req);
    match decision {
        Decision::Deny { stage, invariant, .. } => {
            assert_eq!(stage, Stage::Budget);
            assert_eq!(invariant.as_deref(), Some("I2"));
        }
        other => panic!("expected budget denial, got {other:?}"),
    }
    assert_eq!(h.next_lease, 0, "no lease may be issued on a budget denial");
}

#[test]
fn revoked_capability_is_denied_at_the_capability_stage() {
    let mut h = harness(1_000);
    h.registry.revoke(&h.handle).unwrap();
    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let req = request(&h.handle, PERMIT_FS_WRITE, None);
    match pipeline.authorize(&req) {
        Decision::Deny { stage, invariant, .. } => {
            assert_eq!(stage, Stage::Capability);
            assert_eq!(invariant.as_deref(), Some("I3"));
        }
        other => panic!("expected capability denial, got {other:?}"),
    }
}

#[test]
fn widening_the_request_is_denied_at_the_resource_stage() {
    let mut h = harness(1_000);
    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let mut req = request(&h.handle, PERMIT_FS_WRITE, None);
    req.constraints = vec![Constraint::Path("/**".to_string())];
    match pipeline.authorize(&req) {
        Decision::Deny { stage, invariant, .. } => {
            assert_eq!(stage, Stage::Resource);
            assert_eq!(invariant.as_deref(), Some("I1"));
        }
        other => panic!("expected resource denial, got {other:?}"),
    }
}

#[test]
fn untrusted_tool_name_is_denied_before_policy() {
    let mut h = harness(1_000);
    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let mut req = request(&h.handle, PERMIT_FS_WRITE, None);
    req.sink = Some(Sink::ToolName);
    req.sink_value = "delete_all";
    req.provenance = Provenance::from(Origin::Web);
    match pipeline.authorize(&req) {
        Decision::Deny { stage, invariant, .. } => {
            assert_eq!(stage, Stage::Constraints);
            assert_eq!(invariant.as_deref(), Some("I4"));
        }
        other => panic!("expected constraint denial, got {other:?}"),
    }
}

#[test]
fn pending_approval_stops_the_call_and_releases_the_hold() {
    let mut h = harness(1_000);
    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let mut req = request(&h.handle, PERMIT_FS_WRITE, Some(BudgetVector::money(100)));
    req.requires_approval = true;
    let decision = pipeline.authorize(&req);
    assert_eq!(decision.stage(), Stage::Approval);
    assert!(matches!(decision, Decision::NeedsHuman { .. }));
    assert_eq!(h.next_lease, 0);

    // The reservation made for this attempt was returned.
    let record = h.registry.record("cap-0000000000000001").unwrap();
    let account = h.ledger.account(&record.cap_id).unwrap();
    assert_eq!(account.reserved.money_micro_usd, 0);
}

#[test]
fn approved_digest_lets_the_call_through() {
    let mut h = harness(1_000);
    let approved = |digest: &str| digest == "sha256:abc";
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let mut req = request(&h.handle, PERMIT_FS_WRITE, Some(BudgetVector::money(100)));
    req.requires_approval = true;
    assert!(pipeline.authorize(&req).is_allowed());
}

#[test]
fn idempotent_retry_does_not_double_reserve() {
    let mut h = harness(1_000);
    let approved = |_: &str| false;
    {
        let mut pipeline = Pipeline {
            registry: &h.registry,
            ledger: &mut h.ledger,
            approved: &approved,
            next_lease: &mut h.next_lease,
        };
        let req = request(&h.handle, PERMIT_FS_WRITE, Some(BudgetVector::money(100)));
        assert!(pipeline.authorize(&req).is_allowed());
        assert!(pipeline.authorize(&req).is_allowed());
    }
    let record = h.registry.record("cap-0000000000000001").unwrap();
    let account = h.ledger.account(&record.cap_id).unwrap();
    assert_eq!(
        account.reserved.money_micro_usd, 100,
        "the same idempotency key must not reserve twice"
    );
}

#[test]
fn ledger_errors_surface_as_budget_denials() {
    let mut h = harness(1_000);
    // Freeze the account out from under the pipeline.
    let record = h.registry.record("cap-0000000000000001").unwrap();
    let account_id = record.cap_id.clone();
    h.ledger.freeze(&account_id).unwrap();

    let approved = |_: &str| false;
    let mut pipeline = Pipeline {
        registry: &h.registry,
        ledger: &mut h.ledger,
        approved: &approved,
        next_lease: &mut h.next_lease,
    };
    let req = request(&h.handle, PERMIT_FS_WRITE, Some(BudgetVector::money(100)));
    match pipeline.authorize(&req) {
        Decision::Deny { stage, .. } => assert_eq!(stage, Stage::Budget),
        other => panic!("expected budget denial, got {other:?}"),
    }
    // And the frozen account is still frozen, not silently reopened.
    assert!(matches!(
        h.ledger
            .reserve(&account_id, BudgetVector::money(1), "x")
            .unwrap_err(),
        LedgerError::AccountNotActive { .. }
    ));
}
