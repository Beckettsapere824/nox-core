//! T52: a crash storm escalates instead of looping, and an unlimited restart
//! policy cannot be constructed at all.

use agentd::supervisor::{
    retryable, EscalationTarget, RestartPolicy, Supervision, Supervisor, SupervisorError,
};
use nox_core::FailureKind;

#[test]
fn an_unbounded_policy_cannot_be_constructed() {
    // T52 bug confirmation: the first draft accepted max_restarts = 0 and then
    // restarted forever.
    assert!(matches!(
        RestartPolicy::new(0, 60),
        Err(SupervisorError::UnboundedPolicy { .. })
    ));
    assert!(matches!(
        RestartPolicy::new(3, 0),
        Err(SupervisorError::UnboundedPolicy { .. })
    ));
    assert!(RestartPolicy::new(3, 60).is_ok());
}

#[test]
fn a_crash_storm_escalates_rather_than_looping() {
    let mut sup = Supervisor::new();
    sup.register("inst-1", RestartPolicy::new(3, 60).unwrap());

    // Three crashes inside the window: three restarts.
    for i in 0..3 {
        let outcome = sup
            .on_failure("inst-1", FailureKind::Crash, 100 + i)
            .unwrap();
        assert_eq!(outcome, Supervision::Restart { attempt: i as u32 + 1 });
    }

    // The fourth must escalate, not restart.
    let outcome = sup.on_failure("inst-1", FailureKind::Crash, 104).unwrap();
    match outcome {
        Supervision::Escalate { to, reason } => {
            assert_eq!(to, EscalationTarget::Safety);
            assert!(reason.contains("ceiling"), "reason was {reason}");
        }
        other => panic!("a crash storm must escalate, got {other:?}"),
    }

    // The count did not grow: a refused restart is not a restart.
    assert_eq!(sup.restart_count("inst-1"), 3);
}

#[test]
fn the_ceiling_is_per_window_not_per_lifetime() {
    let mut sup = Supervisor::new();
    sup.register("inst-1", RestartPolicy::new(2, 60).unwrap());

    sup.on_failure("inst-1", FailureKind::Crash, 100).unwrap();
    sup.on_failure("inst-1", FailureKind::Crash, 110).unwrap();
    // Third inside the window escalates.
    assert!(matches!(
        sup.on_failure("inst-1", FailureKind::Crash, 120).unwrap(),
        Supervision::Escalate { .. }
    ));

    // Past the window, the earlier restarts no longer count.
    let outcome = sup.on_failure("inst-1", FailureKind::Crash, 200).unwrap();
    assert!(matches!(outcome, Supervision::Restart { .. }));
}

#[test]
fn a_policy_denial_is_never_retried() {
    let mut sup = Supervisor::new();
    sup.register("inst-1", RestartPolicy::new(10, 60).unwrap());
    let outcome = sup
        .on_failure("inst-1", FailureKind::PolicyDenied, 100)
        .unwrap();
    match outcome {
        Supervision::Stop { reason } => assert!(reason.contains("policy denied")),
        other => panic!("a policy denial must not be retried, got {other:?}"),
    }
    assert_eq!(sup.restart_count("inst-1"), 0);
}

#[test]
fn a_revocation_is_never_retried() {
    let mut sup = Supervisor::new();
    sup.register("inst-1", RestartPolicy::new(10, 60).unwrap());
    assert!(matches!(
        sup.on_failure("inst-1", FailureKind::Revoked, 100).unwrap(),
        Supervision::Stop { .. }
    ));
}

#[test]
fn a_budget_exhaustion_escalates_to_safety() {
    let mut sup = Supervisor::new();
    sup.register("inst-1", RestartPolicy::new(10, 60).unwrap());
    match sup
        .on_failure("inst-1", FailureKind::BudgetExhausted, 100)
        .unwrap()
    {
        Supervision::Escalate { to, .. } => assert_eq!(to, EscalationTarget::Safety),
        other => panic!("budget exhaustion must escalate, got {other:?}"),
    }
}

#[test]
fn invalid_evidence_escalates_to_a_human() {
    let mut sup = Supervisor::new();
    sup.register("inst-1", RestartPolicy::new(10, 60).unwrap());
    match sup
        .on_failure("inst-1", FailureKind::EvidenceInvalid, 100)
        .unwrap()
    {
        Supervision::Escalate { to, .. } => assert_eq!(to, EscalationTarget::Human),
        other => panic!("invalid evidence needs a human, got {other:?}"),
    }
}

#[test]
fn retryable_kinds_are_exactly_the_infrastructure_faults() {
    assert!(retryable(FailureKind::Crash));
    assert!(retryable(FailureKind::Timeout));
    assert!(retryable(FailureKind::ExternalFailure));
    assert!(retryable(FailureKind::ModelFailure));
    assert!(!retryable(FailureKind::PolicyDenied));
    assert!(!retryable(FailureKind::Revoked));
    assert!(!retryable(FailureKind::BudgetExhausted));
    assert!(!retryable(FailureKind::EvidenceInvalid));
}

#[test]
fn unknown_instance_is_reported() {
    let mut sup = Supervisor::new();
    assert!(matches!(
        sup.on_failure("nope", FailureKind::Crash, 1).unwrap_err(),
        SupervisorError::UnknownInstance(_)
    ));
}

#[test]
fn a_failure_storm_over_many_instances_stays_bounded_per_lineage() {
    // The supervisor must not confuse lineages: one instance's storm does not
    // consume another's restarts.
    let mut sup = Supervisor::new();
    sup.register("a", RestartPolicy::new(1, 60).unwrap());
    sup.register("b", RestartPolicy::new(1, 60).unwrap());

    sup.on_failure("a", FailureKind::Crash, 10).unwrap();
    assert!(matches!(
        sup.on_failure("a", FailureKind::Crash, 11).unwrap(),
        Supervision::Escalate { .. }
    ));

    // b still has its own allowance.
    assert!(matches!(
        sup.on_failure("b", FailureKind::Crash, 12).unwrap(),
        Supervision::Restart { .. }
    ));
}
