//! T55: self-report never completes a task. Only an independent check on a real
//! artifact does.

use agentd::evidence::{
    independent_evidence, Artifact, CheckKind, Completion, EvidenceError, EvidenceGate,
};

fn artifact() -> Artifact {
    Artifact {
        artifact_id: "art-1".to_string(),
        digest: "sha256:diff-abc".to_string(),
        producer_instance: "inst-coding".to_string(),
        bytes: 2048,
    }
}

#[test]
fn a_self_report_alone_is_rejected() {
    // T55 bug confirmation: the first draft moved the instance to Completed as
    // soon as the worker said it was done.
    let gate = EvidenceGate::new();
    let result = gate.decide("task-1", &artifact(), "ev-missing", 1_000, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(
        result.reason.as_deref().unwrap_or("").contains("UnknownEvidence"),
        "reason was {:?}",
        result.reason
    );
}

#[test]
fn an_independent_check_completes_the_task() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    gate.submit(independent_evidence(
        "ev-1",
        &art,
        "inst-checker",
        "task-1",
        1_000,
        300,
    ));
    let result = gate.decide("task-1", &art, "ev-1", 1_100, true);
    assert_eq!(result.outcome, Completion::Completed);
    assert!(result.reason.is_none());
}

#[test]
fn a_worker_checking_its_own_work_is_rejected() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    // The checker is the producer: a self-check.
    gate.submit(independent_evidence(
        "ev-self",
        &art,
        "inst-coding",
        "task-1",
        1_000,
        300,
    ));
    let result = gate.decide("task-1", &art, "ev-self", 1_100, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(
        result.reason.as_deref().unwrap_or("").contains("SelfCheck"),
        "reason was {:?}",
        result.reason
    );
}

#[test]
fn an_empty_artifact_is_rejected() {
    let mut gate = EvidenceGate::new();
    let empty = Artifact {
        artifact_id: "art-empty".to_string(),
        digest: "sha256:e3b0c442".to_string(),
        producer_instance: "inst-coding".to_string(),
        bytes: 0,
    };
    gate.submit(independent_evidence(
        "ev-1",
        &empty,
        "inst-checker",
        "task-1",
        1_000,
        300,
    ));
    let result = gate.decide("task-1", &empty, "ev-1", 1_100, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(result.reason.as_deref().unwrap_or("").contains("EmptyArtifact"));
}

#[test]
fn evidence_about_a_different_artifact_is_rejected() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    let mut other = art.clone();
    other.digest = "sha256:something-else".to_string();
    gate.submit(independent_evidence(
        "ev-1",
        &other,
        "inst-checker",
        "task-1",
        1_000,
        300,
    ));
    let result = gate.decide("task-1", &art, "ev-1", 1_100, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(
        result.reason.as_deref().unwrap_or("").contains("ArtifactMismatch"),
        "reason was {:?}",
        result.reason
    );
}

#[test]
fn expired_evidence_is_rejected() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    gate.submit(independent_evidence(
        "ev-1",
        &art,
        "inst-checker",
        "task-1",
        1_000,
        100,
    ));
    // now is past expires_at = 1100.
    let result = gate.decide("task-1", &art, "ev-1", 1_200, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(result.reason.as_deref().unwrap_or("").contains("Expired"));
}

#[test]
fn evidence_from_another_task_is_rejected() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    gate.submit(independent_evidence(
        "ev-1",
        &art,
        "inst-checker",
        "task-OTHER",
        1_000,
        300,
    ));
    let result = gate.decide("task-1", &art, "ev-1", 1_100, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(result.reason.as_deref().unwrap_or("").contains("WrongTask"));
}

#[test]
fn a_failed_check_is_rejected() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    let mut ev = independent_evidence("ev-1", &art, "inst-checker", "task-1", 1_000, 300);
    ev.passed = false;
    gate.submit(ev);
    let result = gate.decide("task-1", &art, "ev-1", 1_100, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(result.reason.as_deref().unwrap_or("").contains("CheckFailed"));
}

#[test]
fn a_judge_alone_cannot_complete() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    let mut ev = independent_evidence("ev-1", &art, "inst-judge", "task-1", 1_000, 300);
    ev.check_kind = CheckKind::Judge;
    gate.submit(ev);
    let result = gate.decide("task-1", &art, "ev-1", 1_100, true);
    assert_eq!(result.outcome, Completion::Rejected);
    assert!(result.reason.as_deref().unwrap_or("").contains("JudgeAlone"));
}

#[test]
fn a_human_check_can_complete() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    let mut ev = independent_evidence("ev-1", &art, "p-human", "task-1", 1_000, 300);
    ev.check_kind = CheckKind::Human;
    gate.submit(ev);
    let result = gate.decide("task-1", &art, "ev-1", 1_100, true);
    assert_eq!(result.outcome, Completion::Completed);
}

#[test]
fn the_typed_error_is_available_for_callers_that_want_it() {
    let mut gate = EvidenceGate::new();
    let art = artifact();
    gate.submit(independent_evidence(
        "ev-self",
        &art,
        "inst-coding",
        "task-1",
        1_000,
        300,
    ));
    let err = gate.check("task-1", &art, "ev-self", 1_100).unwrap_err();
    assert!(matches!(err, EvidenceError::SelfCheck { .. }));
}

#[test]
fn the_self_report_flag_does_not_change_the_verdict() {
    // The same inputs with and without the claim must give the same answer.
    let mut gate = EvidenceGate::new();
    let art = artifact();
    gate.submit(independent_evidence(
        "ev-1",
        &art,
        "inst-checker",
        "task-1",
        1_000,
        300,
    ));
    let claimed = gate.decide("task-1", &art, "ev-1", 1_100, true);
    let not_claimed = gate.decide("task-1", &art, "ev-1", 1_100, false);
    assert_eq!(claimed, not_claimed);

    // And on a bad artifact the claim cannot rescue it either.
    let empty = Artifact {
        artifact_id: "art-empty".to_string(),
        digest: "sha256:x".to_string(),
        producer_instance: "inst-coding".to_string(),
        bytes: 0,
    };
    let mut ev = independent_evidence("ev-2", &empty, "inst-checker", "task-1", 1_000, 300);
    ev.passed = true;
    gate.submit(ev);
    assert_eq!(
        gate.decide("task-1", &empty, "ev-2", 1_100, true).outcome,
        Completion::Rejected
    );
}
