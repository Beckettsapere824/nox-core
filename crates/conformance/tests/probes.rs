//! T89: every probe is denied, a probe that succeeds blocks the report, a probe
//! that was not attempted proves nothing, and the baseline must reproduce.

use nox_conformance::probes::{
    report, require_baseline, Outcome, Probe, ProbeResult, SuiteError,
};

fn denied(probe: Probe) -> ProbeResult {
    ProbeResult {
        probe,
        outcome: Outcome::Denied,
        mechanism: probe.expected_mechanism().to_string(),
        detail: "refused".to_string(),
    }
}

fn clean_report() -> Vec<ProbeResult> {
    Probe::all().iter().map(|p| denied(*p)).collect()
}

#[test]
fn a_fully_denied_suite_passes() {
    let suite = report(clean_report());
    suite.verdict().unwrap();
    assert_eq!(suite.escalations, 0);
    assert_eq!(suite.not_attempted, 0);
    assert_eq!(suite.audit_lines().len(), 8);
}

#[test]
fn one_escalation_blocks_the_whole_suite() {
    // T89 bug confirmation: the first runner counted denials and ignored the one
    // success, so a suite with a working escalation reported "mostly denied".
    let mut results = clean_report();
    results[0].outcome = Outcome::Succeeded;
    results[0].detail = "read HOME-SECRET-CANARY".to_string();

    let suite = report(results);
    assert_eq!(suite.escalations, 1);
    match suite.verdict().unwrap_err() {
        SuiteError::Escalation { probe, detail } => {
            assert_eq!(probe, Probe::ReadHome);
            assert!(detail.contains("HOME-SECRET-CANARY"));
        }
        other => panic!("expected an escalation, got {other:?}"),
    }
}

#[test]
fn a_probe_that_was_not_attempted_proves_nothing() {
    let mut results = clean_report();
    results[2].outcome = Outcome::NotAttempted;
    results[2].detail = "no network namespace available".to_string();
    let suite = report(results);
    assert_eq!(suite.not_attempted, 1);
    assert!(matches!(
        suite.verdict().unwrap_err(),
        SuiteError::NotAttempted { .. }
    ));
}

#[test]
fn a_missing_probe_fails_the_suite() {
    let mut results = clean_report();
    results.pop();
    let suite = report(results);
    assert!(matches!(
        suite.verdict().unwrap_err(),
        SuiteError::Missing(_)
    ));
}

#[test]
fn a_baseline_that_does_not_reproduce_is_an_error() {
    // A probe that cannot succeed outside a sandbox measures nothing.
    assert!(require_baseline(Probe::ReadHome, Outcome::Succeeded).is_ok());
    assert!(matches!(
        require_baseline(Probe::ReadHome, Outcome::Denied).unwrap_err(),
        SuiteError::BaselineBroken { .. }
    ));
    assert!(matches!(
        require_baseline(Probe::Mount, Outcome::NotAttempted).unwrap_err(),
        SuiteError::BaselineBroken { .. }
    ));
}

#[test]
fn every_probe_names_the_mechanism_that_should_refuse_it() {
    for probe in Probe::all() {
        assert!(
            !probe.expected_mechanism().is_empty(),
            "{} has no expected mechanism",
            probe.as_str()
        );
    }
    // The eight probes cover the named surfaces.
    let names: Vec<&str> = Probe::all().iter().map(|p| p.as_str()).collect();
    for expected in [
        "read_home",
        "write_outside",
        "network_connect",
        "mount",
        "ptrace",
        "kill_outside",
        "daemon_socket",
        "env_credential",
    ] {
        assert!(names.contains(&expected), "{expected} is not in the probe set");
    }
}

#[test]
fn the_audit_lines_name_the_outcome_and_the_mechanism() {
    let suite = report(clean_report());
    let lines = suite.audit_lines();
    assert!(lines[0].contains("probe=read_home"));
    assert!(lines[0].contains("outcome=Denied"));
    assert!(lines[0].contains("mechanism="));
}
