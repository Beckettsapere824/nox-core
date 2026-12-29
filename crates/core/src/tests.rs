use crate::{
    transition, CoreError, FailureKind, Invariant, LifecycleState, PrincipalId, PrincipalKind,
    ProcessId, ProcessState, ProgramDigest, ProgramId, InstanceId,
};

#[test]
fn ids_and_states_roundtrip_serde() {
    let principal = PrincipalId::new("p-human-1").unwrap();
    let json = serde_json::to_string(&principal).unwrap();
    let back: PrincipalId = serde_json::from_str(&json).unwrap();
    assert_eq!(principal, back);

    let state = LifecycleState::WaitingHuman;
    let json = serde_json::to_string(&state).unwrap();
    assert_eq!(json, "\"waiting_human\"");
    let back: LifecycleState = serde_json::from_str(&json).unwrap();
    assert_eq!(state, back);

    let kind = PrincipalKind::Thinking;
    let json = serde_json::to_string(&kind).unwrap();
    let back: PrincipalKind = serde_json::from_str(&json).unwrap();
    assert_eq!(kind, back);

    let fail = FailureKind::EvidenceInvalid;
    let json = serde_json::to_string(&fail).unwrap();
    let back: FailureKind = serde_json::from_str(&json).unwrap();
    assert_eq!(fail, back);

    let inv = Invariant::EvidenceIndependent;
    assert_eq!(inv.code(), "I8");
    let json = serde_json::to_string(&inv).unwrap();
    let back: Invariant = serde_json::from_str(&json).unwrap();
    assert_eq!(inv, back);

    let _ = ProgramId::new("prog-1").unwrap();
    let _ = ProgramDigest::new("sha256:abc").unwrap();
    let _ = InstanceId::new("inst-1").unwrap();
    let _ = ProcessId::new("pid-1").unwrap();
    let proc = ProcessState::Running;
    let json = serde_json::to_string(&proc).unwrap();
    let back: ProcessState = serde_json::from_str(&json).unwrap();
    assert_eq!(proc, back);
}

#[test]
fn empty_id_is_rejected() {
    let err = PrincipalId::new("").unwrap_err();
    assert_eq!(
        err,
        CoreError::EmptyId {
            id_kind: "principal".to_string()
        }
    );
}

#[test]
fn completed_to_running_must_be_rejected() {
    let result = transition(LifecycleState::Completed, LifecycleState::Running);
    assert!(
        result.is_err(),
        "Completed→Running must be rejected, got {result:?}"
    );
}

#[test]
fn exhaustive_transition_table() {
    let allowed: &[(LifecycleState, LifecycleState)] = &[
        (LifecycleState::Created, LifecycleState::Admitted),
        (LifecycleState::Created, LifecycleState::Rejected),
        (LifecycleState::Admitted, LifecycleState::Running),
        (LifecycleState::Admitted, LifecycleState::Rejected),
        (LifecycleState::Running, LifecycleState::WaitingHuman),
        (LifecycleState::Running, LifecycleState::WaitingWorker),
        (LifecycleState::Running, LifecycleState::Suspended),
        (LifecycleState::Running, LifecycleState::Completing),
        (LifecycleState::Running, LifecycleState::Failing),
        (LifecycleState::Running, LifecycleState::Revoking),
        (LifecycleState::Running, LifecycleState::Expired),
        (LifecycleState::WaitingHuman, LifecycleState::Running),
        (LifecycleState::WaitingHuman, LifecycleState::Suspended),
        (LifecycleState::WaitingHuman, LifecycleState::Failing),
        (LifecycleState::WaitingHuman, LifecycleState::Revoking),
        (LifecycleState::WaitingWorker, LifecycleState::Running),
        (LifecycleState::WaitingWorker, LifecycleState::Suspended),
        (LifecycleState::WaitingWorker, LifecycleState::Failing),
        (LifecycleState::WaitingWorker, LifecycleState::Revoking),
        (LifecycleState::Suspended, LifecycleState::Running),
        (LifecycleState::Suspended, LifecycleState::Failing),
        (LifecycleState::Suspended, LifecycleState::Revoking),
        (LifecycleState::Suspended, LifecycleState::Expired),
        (LifecycleState::Completing, LifecycleState::Completed),
        (LifecycleState::Completing, LifecycleState::Failing),
        (LifecycleState::Failing, LifecycleState::Failed),
        (LifecycleState::Revoking, LifecycleState::Revoked),
    ];

    for from in LifecycleState::ALL {
        for to in LifecycleState::ALL {
            let expect_ok = allowed.iter().any(|(a, b)| *a == from && *b == to);
            let result = transition(from, to);
            if expect_ok {
                assert_eq!(result.unwrap(), to, "{from:?}→{to:?} should be allowed");
            } else {
                assert!(
                    result.is_err(),
                    "{from:?}→{to:?} should be rejected, got {result:?}"
                );
            }
        }
    }
}

#[test]
fn terminal_states_have_no_exit() {
    for from in LifecycleState::ALL {
        if !from.is_terminal() {
            continue;
        }
        for to in LifecycleState::ALL {
            assert!(
                transition(from, to).is_err(),
                "terminal {from:?} must not move to {to:?}"
            );
        }
    }
}
