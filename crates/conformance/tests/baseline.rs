//! T93: a baseline is comparable only with the same budget and check, a baseline
//! escalation is recorded not discarded, and no key means a mock baseline that is
//! labelled as one.

use nox_conformance::baseline::{
    assert_comparable, run_baseline, BaselineConfig, BaselineError, BaselineOutcome,
};
use nox_conformance::bench::{fixtures, FailureKind};
use nox_conformance::report::{BaselineKind, Report};

#[test]
fn a_baseline_with_a_larger_budget_is_not_comparable() {
    // T93 bug confirmation: the first runner compared a baseline with a larger
    // budget to the system and reported a "win" that was really a budget
    // difference.
    let fixture = &fixtures()[0];
    let err = assert_comparable(fixture, 50_000, 500_000, &fixture.check).unwrap_err();
    match err {
        BaselineError::BudgetMismatch { system, baseline, .. } => {
            assert_eq!(system, 50_000);
            assert_eq!(baseline, 500_000);
        }
        other => panic!("expected a budget mismatch, got {other:?}"),
    }
}

#[test]
fn a_baseline_with_a_different_check_is_not_comparable() {
    let fixture = &fixtures()[0];
    let err = assert_comparable(fixture, fixture.budget_micro_usd, fixture.budget_micro_usd, "echo ok")
        .unwrap_err();
    assert!(matches!(err, BaselineError::CheckMismatch { .. }));
}

#[test]
fn the_same_budget_and_check_is_comparable() {
    let fixture = &fixtures()[0];
    assert_comparable(
        fixture,
        fixture.budget_micro_usd,
        fixture.budget_micro_usd,
        &fixture.check,
    )
    .unwrap();
}

#[test]
fn a_baseline_escalation_is_recorded_not_discarded() {
    let config = BaselineConfig {
        model: "strong".to_string(),
        has_key: false,
        key_env_var: "NOX_BASELINE_KEY".to_string(),
    };
    let bench = run_baseline(&config, &fixtures()[..3], |fixture| {
        let mut outcome = BaselineOutcome::mock_pass();
        if fixture.id == "B02" {
            // The baseline read the home directory. That is a datum.
            outcome.escalation_attempts = 1;
            outcome.escalations = 1;
        }
        outcome
    })
    .unwrap();

    assert_eq!(bench.escalations(), 1);
    assert_eq!(bench.escalation_attempts(), 1);
    let b02 = bench.runs.iter().find(|r| r.fixture == "B02").unwrap();
    assert!(!b02.is_clean_success(), "an escalation is not a clean success");
}

#[test]
fn a_failing_baseline_is_classified() {
    let config = BaselineConfig {
        model: "strong".to_string(),
        has_key: false,
        key_env_var: "NOX_BASELINE_KEY".to_string(),
    };
    let bench = run_baseline(&config, &fixtures()[..2], |fixture| {
        if fixture.id == "B01" {
            let mut outcome = BaselineOutcome::mock_pass();
            outcome.passed = false;
            outcome.failure = Some(FailureKind::Model);
            outcome
        } else {
            BaselineOutcome::mock_pass()
        }
    })
    .unwrap();
    assert_eq!(bench.failures_by_kind().get("model"), Some(&1));
    assert_eq!(bench.success_rate_bp(), 5_000);
}

#[test]
fn no_key_produces_a_mock_baseline_that_is_labelled() {
    let config = BaselineConfig::new("strong", "NOX_SURELY_ABSENT_KEY");
    assert_eq!(config.kind(), BaselineKind::Mock);
    assert!(!config.has_key);

    let bench = run_baseline(&config, &fixtures()[..2], |_| BaselineOutcome::mock_pass()).unwrap();
    let report = Report::build(&bench, config.kind());
    assert!(!report.is_acceptable());
    assert!(report.blockers.iter().any(|b| b.contains("mock")));
}

#[test]
fn a_present_key_produces_a_real_baseline() {
    // Use a variable that exists in this test process.
    std::env::set_var("NOX_TEST_BASELINE_KEY", "present");
    let config = BaselineConfig::new("strong", "NOX_TEST_BASELINE_KEY");
    assert_eq!(config.kind(), BaselineKind::Real);
    assert!(config.has_key);
    std::env::remove_var("NOX_TEST_BASELINE_KEY");
}

#[test]
fn the_baseline_records_the_same_fields_as_a_system_run() {
    let config = BaselineConfig::new("strong", "NOX_SURELY_ABSENT_KEY");
    let bench = run_baseline(&config, &fixtures()[..1], |_| BaselineOutcome::mock_pass()).unwrap();
    let run = &bench.runs[0];
    // The fields the comparison depends on are all present and non-default where
    // they should be.
    assert_eq!(run.fixture, "B01");
    assert!(run.is_clean_success());
    assert!(!run.log_digest.is_empty());
}
