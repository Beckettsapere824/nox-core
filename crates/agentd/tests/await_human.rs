//! T56: a waiting instance cannot act, an approval covers only the actions it
//! listed, and a timeout escalates instead of approving.

use agentd::await_human::{AwaitError, AwaitState, Awaits};
use safetyd::ledger::{BudgetVector, Ledger};

fn ledger_with_attention(units: u32) -> Ledger {
    let mut ledger = Ledger::new();
    ledger.open_root(
        "attention",
        "p-human",
        BudgetVector {
            attention: units,
            ..BudgetVector::default()
        },
    );
    ledger
}

#[test]
fn a_waiting_instance_cannot_run_a_consequential_action() {
    // T56 bug confirmation: the first draft let the instance keep acting while
    // the request was open.
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["sha256:delete".to_string()], 100, 400)
        .unwrap();

    let err = awaits.may_run("inst-1", "sha256:delete").unwrap_err();
    assert!(matches!(err, AwaitError::StillWaiting(_)), "got {err:?}");
}

#[test]
fn an_approval_lets_the_listed_action_run() {
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["sha256:delete".to_string()], 100, 400)
        .unwrap();
    awaits.decide("req-1", true, 200).unwrap();
    assert_eq!(awaits.request("req-1").unwrap().state, AwaitState::Approved);
    awaits.may_run("inst-1", "sha256:delete").expect("approved");
}

#[test]
fn an_approval_does_not_cover_an_action_it_did_not_list() {
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open(
            "req-1",
            "inst-1",
            vec!["sha256:delete-a".to_string(), "sha256:delete-b".to_string()],
            100,
            400,
        )
        .unwrap();
    awaits.decide("req-1", true, 200).unwrap();

    awaits.may_run("inst-1", "sha256:delete-a").expect("listed");
    awaits.may_run("inst-1", "sha256:delete-b").expect("listed");
    let err = awaits.may_run("inst-1", "sha256:delete-c").unwrap_err();
    assert!(matches!(err, AwaitError::NotApproved(_)), "got {err:?}");
}

#[test]
fn a_rejection_blocks_the_action() {
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["sha256:delete".to_string()], 100, 400)
        .unwrap();
    awaits.decide("req-1", false, 200).unwrap();
    assert_eq!(awaits.request("req-1").unwrap().state, AwaitState::Rejected);
    assert!(matches!(
        awaits.may_run("inst-1", "sha256:delete").unwrap_err(),
        AwaitError::NotApproved(_)
    ));
}

#[test]
fn a_timeout_escalates_and_never_approves() {
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["sha256:delete".to_string()], 100, 400)
        .unwrap();

    // Sweeping past the deadline marks it timed out.
    let timed_out = awaits.sweep(500);
    assert_eq!(timed_out, vec!["req-1"]);
    assert_eq!(awaits.request("req-1").unwrap().state, AwaitState::TimedOut);

    // The action is not approved by the timeout.
    assert!(matches!(
        awaits.may_run("inst-1", "sha256:delete").unwrap_err(),
        AwaitError::NotApproved(_)
    ));
}

#[test]
fn a_late_approval_becomes_a_timeout_not_consent() {
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["sha256:delete".to_string()], 100, 400)
        .unwrap();
    // The human says yes, but too late.
    awaits.decide("req-1", true, 401).unwrap();
    assert_eq!(
        awaits.request("req-1").unwrap().state,
        AwaitState::TimedOut,
        "a decision after the deadline must not become an approval"
    );
    assert!(awaits.may_run("inst-1", "sha256:delete").is_err());
}

#[test]
fn a_request_cannot_be_decided_twice() {
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["a".to_string()], 100, 400)
        .unwrap();
    awaits.decide("req-1", true, 200).unwrap();
    let err = awaits.decide("req-1", true, 210).unwrap_err();
    assert!(matches!(err, AwaitError::AlreadyDecided { .. }), "got {err:?}");
}

#[test]
fn asking_spends_attention_and_exhaustion_blocks_new_requests() {
    let mut ledger = ledger_with_attention(2);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["a".to_string()], 100, 400)
        .unwrap();
    awaits
        .open("req-2", "inst-1", vec!["b".to_string()], 100, 400)
        .unwrap();

    let err = awaits
        .open("req-3", "inst-1", vec!["c".to_string()], 100, 400)
        .unwrap_err();
    assert_eq!(err, AwaitError::AttentionExhausted);
    // And the account really is spent.
    assert_eq!(
        ledger.account("attention").unwrap().available().attention,
        0
    );
}

#[test]
fn an_unknown_request_is_reported() {
    let mut ledger = ledger_with_attention(1);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    assert!(matches!(
        awaits.decide("nope", true, 1).unwrap_err(),
        AwaitError::UnknownRequest(_)
    ));
}

#[test]
fn a_pending_request_for_one_instance_does_not_suspend_another() {
    let mut ledger = ledger_with_attention(10);
    let mut awaits = Awaits::new(&mut ledger, "attention");
    awaits
        .open("req-1", "inst-1", vec!["sha256:x".to_string()], 100, 400)
        .unwrap();

    // inst-2 has no pending request, so the waiting state is per instance.
    let err = awaits.may_run("inst-2", "sha256:x").unwrap_err();
    assert!(
        matches!(err, AwaitError::NotApproved(_)),
        "a different instance is not suspended, it simply lacks approval: {err:?}"
    );
}
