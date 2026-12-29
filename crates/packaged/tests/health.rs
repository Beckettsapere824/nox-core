//! T80: a failed health check forces a rollback, an empty report is a failure,
//! and a revoked package fails on the next call from a running instance.

use packaged::health::{
    check_call, evaluate, rollback_outcome, rollback_required, CallError, HealthCheck, HealthReport,
    Revocations,
};

#[test]
fn a_failed_health_check_forces_a_rollback() {
    // T80 bug confirmation: the first version logged the failure and left the
    // bad generation active.
    let report = HealthReport {
        generation: "gen-2".to_string(),
        checks: vec![
            HealthCheck {
                name: "safetyd".to_string(),
                passed: true,
                detail: "ok".to_string(),
            },
            HealthCheck {
                name: "agentd".to_string(),
                passed: false,
                detail: "did not answer within 5s".to_string(),
            },
        ],
    };
    assert!(rollback_required(&report));
    let outcome = rollback_outcome(&report, "gen-1").unwrap();
    assert_eq!(outcome.from_generation, "gen-2");
    assert_eq!(outcome.to_generation, "gen-1");
    assert!(outcome.forced);
    assert!(outcome.reason.contains("agentd"));
}

#[test]
fn a_healthy_report_does_not_roll_back() {
    let report = HealthReport {
        generation: "gen-2".to_string(),
        checks: vec![HealthCheck {
            name: "agentd".to_string(),
            passed: true,
            detail: "ok".to_string(),
        }],
    };
    assert!(!rollback_required(&report));
    assert!(rollback_outcome(&report, "gen-1").is_none());
    evaluate(&report).unwrap();
}

#[test]
fn an_empty_health_report_is_a_failure() {
    let report = HealthReport::default();
    assert!(
        evaluate(&report).is_err(),
        "a check that ran nothing checked nothing"
    );
    assert!(rollback_required(&report));
}

#[test]
fn a_revoked_package_fails_on_the_next_call_from_a_running_instance() {
    let mut revocations = Revocations::new();
    check_call(&revocations, "dev.example.coder", "gen-1", "gen-1", false).unwrap();

    revocations.revoke("dev.example.coder", "security advisory");
    let err = check_call(&revocations, "dev.example.coder", "gen-1", "gen-1", false).unwrap_err();
    match err {
        CallError::Revoked { reason, .. } => assert_eq!(reason, "security advisory"),
        other => panic!("expected a revocation, got {other:?}"),
    }
}

#[test]
fn a_new_spawn_must_match_the_active_generation() {
    let revocations = Revocations::new();
    assert!(matches!(
        check_call(&revocations, "p", "gen-2", "gen-1", true).unwrap_err(),
        CallError::StaleGeneration { .. }
    ));
    // A running instance keeps its generation without error.
    check_call(&revocations, "p", "gen-2", "gen-1", false).unwrap();
}
