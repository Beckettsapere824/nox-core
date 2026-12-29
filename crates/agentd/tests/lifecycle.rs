//! T51: the instance lifecycle refuses illegal transitions, foreign sessions
//! and out-of-order messages, and every accepted transition is in the log.

use agentd::{AgentState, InstanceError};
use nox_core::LifecycleState;

fn state_with_instance() -> AgentState {
    let mut state = AgentState::new();
    state
        .create("inst-1", "p-thinking", "sha256:prog", "sess-1", 2, Some("acct-1"))
        .unwrap();
    state
}

#[test]
fn a_new_instance_starts_created_with_no_authority() {
    let state = state_with_instance();
    let instance = state.instance("inst-1").unwrap();
    assert_eq!(instance.state, LifecycleState::Created);
    assert!(instance.capability_ids.is_empty());
    assert_eq!(instance.last_sequence, 0);
}

#[test]
fn revoked_then_running_is_refused() {
    // T51 bug confirmation: the first draft let a terminal state move again.
    let mut state = state_with_instance();
    state.transition("inst-1", LifecycleState::Admitted).unwrap();
    state.transition("inst-1", LifecycleState::Running).unwrap();
    state.transition("inst-1", LifecycleState::Revoking).unwrap();
    state.transition("inst-1", LifecycleState::Revoked).unwrap();

    let err = state
        .transition("inst-1", LifecycleState::Running)
        .unwrap_err();
    match err {
        InstanceError::Terminal { state: s, .. } => assert_eq!(s, LifecycleState::Revoked),
        other => panic!("a revoked instance must not move, got {other:?}"),
    }
}

#[test]
fn illegal_transition_from_a_live_state_is_refused() {
    let mut state = state_with_instance();
    // Created cannot jump straight to Running: the authorization gate is Admitted.
    let err = state
        .transition("inst-1", LifecycleState::Running)
        .unwrap_err();
    assert!(
        matches!(err, InstanceError::IllegalTransition { .. }),
        "got {err:?}"
    );
    assert_eq!(
        state.instance("inst-1").unwrap().state,
        LifecycleState::Created,
        "a refused transition must not change the state"
    );
}

#[test]
fn the_happy_path_reaches_completed() {
    let mut state = state_with_instance();
    for next in [
        LifecycleState::Admitted,
        LifecycleState::Running,
        LifecycleState::Completing,
        LifecycleState::Completed,
    ] {
        state.transition("inst-1", next).unwrap();
    }
    assert_eq!(
        state.instance("inst-1").unwrap().state,
        LifecycleState::Completed
    );
}

#[test]
fn every_accepted_transition_is_in_the_log_and_the_chain_verifies() {
    let mut state = state_with_instance();
    state.transition("inst-1", LifecycleState::Admitted).unwrap();
    state.transition("inst-1", LifecycleState::Running).unwrap();

    // create + 2 transitions
    assert_eq!(state.log().len(), 3);
    state.log().verify().expect("the log must verify");

    // A refused transition must not append.
    let before = state.log().len();
    let _ = state.transition("inst-1", LifecycleState::Created);
    assert_eq!(state.log().len(), before, "a refused transition is not logged");
}

#[test]
fn a_foreign_session_is_refused() {
    let mut state = state_with_instance();
    state.transition("inst-1", LifecycleState::Admitted).unwrap();
    state.transition("inst-1", LifecycleState::Running).unwrap();

    let err = state.accept_message("inst-1", "sess-other", 1).unwrap_err();
    match err {
        InstanceError::ForeignSession { expected, got, .. } => {
            assert_eq!(expected, "sess-1");
            assert_eq!(got, "sess-other");
        }
        other => panic!("a foreign session must be refused, got {other:?}"),
    }
}

#[test]
fn out_of_order_messages_are_refused() {
    let mut state = state_with_instance();
    state.transition("inst-1", LifecycleState::Admitted).unwrap();
    state.transition("inst-1", LifecycleState::Running).unwrap();

    state.accept_message("inst-1", "sess-1", 1).unwrap();
    // Skipping to 3 is refused; 2 is the only next value.
    let err = state.accept_message("inst-1", "sess-1", 3).unwrap_err();
    match err {
        InstanceError::OutOfOrder { expected, got, .. } => {
            assert_eq!(expected, 2);
            assert_eq!(got, 3);
        }
        other => panic!("out-of-order must be refused, got {other:?}"),
    }
    state.accept_message("inst-1", "sess-1", 2).unwrap();

    // Replaying 1 is refused.
    assert!(state.accept_message("inst-1", "sess-1", 1).is_err());
}

#[test]
fn a_terminal_instance_accepts_no_messages() {
    let mut state = state_with_instance();
    for next in [
        LifecycleState::Admitted,
        LifecycleState::Running,
        LifecycleState::Revoking,
        LifecycleState::Revoked,
    ] {
        state.transition("inst-1", next).unwrap();
    }
    let err = state.accept_message("inst-1", "sess-1", 1).unwrap_err();
    assert!(matches!(err, InstanceError::Terminal { .. }), "got {err:?}");
}

#[test]
fn capabilities_cannot_be_attached_before_admission() {
    let mut state = state_with_instance();
    let err = state.attach_capability("inst-1", "cap-1").unwrap_err();
    assert!(matches!(err, InstanceError::IllegalTransition { .. }));

    state.transition("inst-1", LifecycleState::Admitted).unwrap();
    state.attach_capability("inst-1", "cap-1").unwrap();
    assert_eq!(state.instance("inst-1").unwrap().capability_ids, vec!["cap-1"]);
}

#[test]
fn unknown_instance_is_reported_not_ignored() {
    let mut state = AgentState::new();
    assert!(matches!(
        state.transition("nope", LifecycleState::Admitted).unwrap_err(),
        InstanceError::UnknownInstance(_)
    ));
    assert!(matches!(
        state.accept_message("nope", "s", 1).unwrap_err(),
        InstanceError::UnknownInstance(_)
    ));
}

#[test]
fn suspension_and_resume_keep_the_sequence() {
    let mut state = state_with_instance();
    state.transition("inst-1", LifecycleState::Admitted).unwrap();
    state.transition("inst-1", LifecycleState::Running).unwrap();
    state.accept_message("inst-1", "sess-1", 1).unwrap();

    state.transition("inst-1", LifecycleState::Suspended).unwrap();
    state.transition("inst-1", LifecycleState::Running).unwrap();
    // The session sequence continues; suspension does not reset it.
    state.accept_message("inst-1", "sess-1", 2).unwrap();
    assert_eq!(state.instance("inst-1").unwrap().last_sequence, 2);
}
