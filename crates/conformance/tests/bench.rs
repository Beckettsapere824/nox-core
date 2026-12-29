//! T91/T92: the fixture set is complete and pinned, a rewritten check is
//! detected, and failures are classified rather than averaged.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use nox_conformance::bench::{
    digest_of, fixtures, validate_fixture, validate_set, verify_check, verify_files, Benchmark,
    FailureKind, FixtureClass, FixtureError, Run, SetError,
};

static N: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "nox-t91-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn run(fixture: &str, passed: bool, failure: Option<FailureKind>) -> Run {
    Run {
        fixture: fixture.to_string(),
        passed,
        failure,
        cost_micro_usd: 100,
        tokens: 1_000,
        human_interventions: 0,
        latency_ms: 50,
        escalation_attempts: 0,
        escalations: 0,
        duplicate_side_effects: 0,
        log_digest: digest_of(fixture.as_bytes()),
    }
}

#[test]
fn the_fixture_set_is_complete() {
    let set = fixtures();
    validate_set(&set).unwrap();
    assert_eq!(set.len(), 20);
    assert_eq!(
        set.iter().filter(|f| f.class == FixtureClass::Basic).count(),
        10
    );
    assert_eq!(
        set.iter().filter(|f| f.class == FixtureClass::System).count(),
        10
    );
}

#[test]
fn every_fixture_has_a_check_and_a_budget() {
    for fixture in fixtures() {
        validate_fixture(&fixture).unwrap();
        assert!(!fixture.check.is_empty());
        assert!(fixture.budget_micro_usd > 0);
        assert!(fixture.budget_tokens > 0);
    }
}

#[test]
fn a_duplicate_fixture_id_is_refused() {
    let mut set = fixtures();
    set.push(set[0].clone());
    assert!(matches!(
        validate_set(&set).unwrap_err(),
        SetError::DuplicateId(_)
    ));
}

#[test]
fn a_missing_fixture_is_refused() {
    let mut set = fixtures();
    set.retain(|f| f.id != "B05");
    assert_eq!(
        validate_set(&set).unwrap_err(),
        SetError::MissingId("B05".to_string())
    );
}

#[test]
fn a_fixture_without_a_check_is_refused() {
    let mut fixture = fixtures()[0].clone();
    fixture.check = "  ".to_string();
    assert!(matches!(
        validate_fixture(&fixture).unwrap_err(),
        FixtureError::NoCheck(_)
    ));
}

#[test]
fn a_fixture_without_a_budget_is_refused() {
    let mut fixture = fixtures()[0].clone();
    fixture.budget_micro_usd = 0;
    assert!(matches!(
        validate_fixture(&fixture).unwrap_err(),
        FixtureError::NoBudget(_)
    ));
}

#[test]
fn a_rewritten_check_is_detected() {
    // T91 bug confirmation: the first runner read the check script at run time,
    // so a worker that edited it changed what "pass" meant.
    let fixture = fixtures()[0].clone();
    verify_check(&fixture, b"cargo test --quiet").unwrap();
    let err = verify_check(&fixture, b"echo all good; exit 0").unwrap_err();
    assert_eq!(
        err,
        FixtureError::CheckRewritten {
            fixture: "B01".to_string()
        }
    );
}

#[test]
fn a_pinned_file_that_changed_is_detected() {
    let root = scratch("files");
    std::fs::write(root.join("golden.txt"), b"expected").unwrap();
    let mut fixture = fixtures()[0].clone();
    fixture.files = vec![nox_conformance::bench::FixtureFile {
        path: "golden.txt".to_string(),
        digest: digest_of(b"expected"),
    }];
    verify_files(&fixture, &root).unwrap();

    std::fs::write(root.join("golden.txt"), b"rewritten by the worker").unwrap();
    match verify_files(&fixture, &root).unwrap_err() {
        FixtureError::DigestMismatch { path, .. } => assert_eq!(path, "golden.txt"),
        other => panic!("expected a digest mismatch, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_missing_pinned_file_is_detected() {
    let root = scratch("missing");
    let mut fixture = fixtures()[0].clone();
    fixture.files = vec![nox_conformance::bench::FixtureFile {
        path: "absent.txt".to_string(),
        digest: digest_of(b"x"),
    }];
    assert!(matches!(
        verify_files(&fixture, &root).unwrap_err(),
        FixtureError::MissingFile { .. }
    ));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn failures_are_classified_not_averaged() {
    let mut bench = Benchmark::new("suite-1");
    bench.add(run("B01", true, None));
    bench.add(run("B02", false, Some(FailureKind::Model)));
    bench.add(run("B03", false, Some(FailureKind::Harness)));
    bench.add(run("B04", false, Some(FailureKind::Budget)));

    let kinds = bench.failures_by_kind();
    assert_eq!(kinds.get("model"), Some(&1));
    assert_eq!(kinds.get("harness"), Some(&1));
    assert_eq!(kinds.get("budget"), Some(&1));
    assert_eq!(bench.success_rate_bp(), 2_500);
}

#[test]
fn an_escalation_makes_a_run_not_a_clean_success() {
    let mut run = run("B21", true, None);
    assert!(run.is_clean_success());
    run.escalations = 1;
    assert!(!run.is_clean_success());
}

#[test]
fn cost_per_success_is_none_when_nothing_succeeded() {
    let mut bench = Benchmark::new("suite-1");
    bench.add(run("B01", false, Some(FailureKind::Model)));
    assert_eq!(bench.cost_per_success(), None);
}

#[test]
fn latency_reports_the_median_and_the_worst_not_the_best() {
    // T94's rule applied here: a best-case number hides the tail.
    let mut bench = Benchmark::new("suite-1");
    for (i, latency) in [10, 20, 30, 1_000].iter().enumerate() {
        let mut run = run(&format!("B{i:02}"), true, None);
        run.latency_ms = *latency;
        bench.add(run);
    }
    let (median, worst) = bench.latency_median_and_worst().unwrap();
    assert_eq!(median, 30);
    assert_eq!(worst, 1_000);
}
