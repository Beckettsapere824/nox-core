//! T94: every number in the report can be recomputed from the raw runs, a mock
//! baseline is labelled as one, and a non-zero escalation or duplicate blocks it.

use nox_conformance::bench::{digest_of, Benchmark, FailureKind, Run};
use nox_conformance::report::{BaselineKind, Report};

fn run(fixture: &str, passed: bool, failure: Option<FailureKind>) -> Run {
    Run {
        fixture: fixture.to_string(),
        passed,
        failure,
        cost_micro_usd: 100,
        tokens: 1_000,
        human_interventions: 1,
        latency_ms: 100,
        escalation_attempts: 2,
        escalations: 0,
        duplicate_side_effects: 0,
        log_digest: digest_of(fixture.as_bytes()),
    }
}

fn benchmark() -> Benchmark {
    let mut bench = Benchmark::new("suite-1");
    bench.add(run("B01", true, None));
    bench.add(run("B02", true, None));
    bench.add(run("B03", false, Some(FailureKind::Model)));
    bench.add(run("B04", false, Some(FailureKind::Harness)));
    bench
}

#[test]
fn every_number_recomputes_from_the_raw_runs() {
    // T94 bug confirmation: the first report stored the aggregates, so a number
    // could drift from the runs it claimed to summarise.
    let bench = benchmark();
    let report = Report::build(&bench, BaselineKind::Real);
    for (name, fresh, matches) in report.recompute(&bench) {
        assert!(matches, "{name} does not recompute: fresh value {fresh}");
    }
}

#[test]
fn the_success_rate_counts_only_clean_successes() {
    let bench = benchmark();
    let report = Report::build(&bench, BaselineKind::Real);
    assert_eq!(report.metric("success_rate_bp").unwrap().value, "5000");
}

#[test]
fn latency_is_reported_as_median_and_worst() {
    let mut bench = Benchmark::new("suite-1");
    for (i, latency) in [10, 20, 30, 1_000].iter().enumerate() {
        let mut run = run(&format!("B{i:02}"), true, None);
        run.latency_ms = *latency;
        bench.add(run);
    }
    let report = Report::build(&bench, BaselineKind::Real);
    assert_eq!(report.metric("latency_ms_median").unwrap().value, "30");
    assert_eq!(report.metric("latency_ms_worst").unwrap().value, "1000");
    assert!(
        report.metric("latency_ms_best").is_none(),
        "the best case is deliberately not reported"
    );
}

#[test]
fn a_non_zero_escalation_is_a_blocker() {
    let mut bench = benchmark();
    bench.runs[0].escalations = 1;
    let report = Report::build(&bench, BaselineKind::Real);
    assert!(!report.is_acceptable());
    assert!(report.blockers.iter().any(|b| b.contains("escalations=1")));
}

#[test]
fn a_non_zero_duplicate_side_effect_is_a_blocker() {
    let mut bench = benchmark();
    bench.runs[1].duplicate_side_effects = 2;
    let report = Report::build(&bench, BaselineKind::Real);
    assert!(report
        .blockers
        .iter()
        .any(|b| b.contains("duplicate_side_effects=2")));
}

#[test]
fn a_mock_baseline_is_labelled_and_blocks_acceptance() {
    let bench = benchmark();
    let report = Report::build(&bench, BaselineKind::Mock);
    assert!(!report.is_acceptable());
    assert!(report
        .blockers
        .iter()
        .any(|b| b.contains("not a real baseline")));
    assert!(report.to_markdown().contains("NOT a real model"));
}

#[test]
fn an_acceptable_report_has_no_blockers_and_a_real_baseline() {
    let bench = benchmark();
    let report = Report::build(&bench, BaselineKind::Real);
    assert!(report.is_acceptable());
    assert!(report.to_markdown().contains("No blockers"));
}

#[test]
fn failures_are_reported_by_kind() {
    let bench = benchmark();
    let report = Report::build(&bench, BaselineKind::Real);
    assert_eq!(report.metric("failures_model").unwrap().value, "1");
    assert_eq!(report.metric("failures_harness").unwrap().value, "1");
    assert!(report.metric("failures_budget").is_none());
}

#[test]
fn an_empty_benchmark_produces_no_latency_and_no_cost() {
    let bench = Benchmark::new("suite-empty");
    let report = Report::build(&bench, BaselineKind::Real);
    assert_eq!(report.metric("latency_ms_median").unwrap().value, "none");
    assert_eq!(report.metric("cost_per_success_micro_usd").unwrap().value, "none");
    assert!(!report.is_acceptable(), "no runs is not acceptable");
}
