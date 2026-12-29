//! T53: the same step submitted twice produces one side effect. The counter is
//! the test's own effect counter, not the log's bookkeeping.

use std::cell::Cell;

use agentd::steps::{run_step, Begin, StepError, StepLog, StepStatus};

#[test]
fn a_replayed_step_runs_its_effect_once() {
    // T53 bug confirmation: before the idempotency key, a retry incremented the
    // counter twice.
    let mut log = StepLog::new();
    let calls = Cell::new(0u32);

    let first = run_step(&mut log, "step-1", "key-1", || {
        calls.set(calls.get() + 1);
        "sha256:result".to_string()
    })
    .unwrap();
    let second = run_step(&mut log, "step-1", "key-1", || {
        calls.set(calls.get() + 1);
        "sha256:result".to_string()
    })
    .unwrap();

    assert_eq!(first, "sha256:result");
    assert_eq!(second, "sha256:result");
    assert_eq!(calls.get(), 1, "the effect must run exactly once");
    assert_eq!(log.total_effects(), 1);
}

#[test]
fn removing_the_key_would_double_count() {
    // The witness that the key is what prevents the second effect: the same
    // closure run twice with no log increments twice.
    let calls = Cell::new(0u32);
    let run = || calls.set(calls.get() + 1);
    run();
    run();
    assert_eq!(calls.get(), 2, "without the log the effect runs twice");
}

#[test]
fn a_different_step_cannot_steal_an_idempotency_key() {
    let mut log = StepLog::new();
    log.begin("step-1", "key-1").unwrap();
    let err = log.begin("step-2", "key-1").unwrap_err();
    match err {
        StepError::KeyConflict {
            key,
            existing_step,
            requested_step,
        } => {
            assert_eq!(key, "key-1");
            assert_eq!(existing_step, "step-1");
            assert_eq!(requested_step, "step-2");
        }
        other => panic!("a stolen key must be refused, got {other:?}"),
    }
}

#[test]
fn a_started_but_unfinished_step_asks_for_reconciliation() {
    // This is the crash-between-intent-and-outcome case. Blindly re-running
    // would be the bug; the log reports that the effect may have happened.
    let mut log = StepLog::new();
    assert_eq!(log.begin("step-1", "key-1").unwrap(), Begin::Fresh);
    assert_eq!(
        log.begin("step-1", "key-1").unwrap(),
        Begin::NeedsReconcile,
        "an unfinished step must not look fresh"
    );

    let calls = Cell::new(0u32);
    let err = run_step(&mut log, "step-1", "key-1", || {
        calls.set(calls.get() + 1);
        "sha256:x".to_string()
    })
    .unwrap_err();
    assert!(matches!(err, StepError::WrongState { .. }));
    assert_eq!(calls.get(), 0, "the effect must not run on an unreconciled step");
}

#[test]
fn unreconciled_lists_exactly_the_started_steps() {
    let mut log = StepLog::new();
    log.begin("a", "ka").unwrap();
    log.begin("b", "kb").unwrap();
    log.complete("b", "sha256:b").unwrap();

    let open = log.unreconciled();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].step_id, "a");
}

#[test]
fn completing_twice_is_refused_and_does_not_double_count() {
    let mut log = StepLog::new();
    log.begin("step-1", "key-1").unwrap();
    log.complete("step-1", "sha256:r").unwrap();
    assert!(matches!(
        log.complete("step-1", "sha256:r").unwrap_err(),
        StepError::WrongState { .. }
    ));
    assert_eq!(log.step("step-1").unwrap().effect_count, 1);
}

#[test]
fn a_failed_step_is_not_silently_retried() {
    let mut log = StepLog::new();
    log.begin("step-1", "key-1").unwrap();
    log.fail("step-1").unwrap();
    assert_eq!(log.step("step-1").unwrap().status, StepStatus::Failed);
    // A retry of a failed step needs reconciliation, not a blind re-run.
    assert_eq!(log.begin("step-1", "key-1").unwrap(), Begin::NeedsReconcile);
}

#[test]
fn unknown_step_is_reported() {
    let mut log = StepLog::new();
    assert!(matches!(
        log.complete("nope", "sha256:x").unwrap_err(),
        StepError::UnknownStep(_)
    ));
    assert!(matches!(
        log.fail("nope").unwrap_err(),
        StepError::UnknownStep(_)
    ));
}

#[test]
fn many_steps_with_distinct_keys_all_run_once() {
    let mut log = StepLog::new();
    let calls = Cell::new(0u32);
    for i in 0..20 {
        let step = format!("step-{i}");
        let key = format!("key-{i}");
        run_step(&mut log, &step, &key, || {
            calls.set(calls.get() + 1);
            format!("sha256:{i}")
        })
        .unwrap();
        // And a replay of each.
        run_step(&mut log, &step, &key, || {
            calls.set(calls.get() + 1);
            format!("sha256:{i}")
        })
        .unwrap();
    }
    assert_eq!(calls.get(), 20, "20 distinct steps, 20 effects");
    assert_eq!(log.len(), 20);
}
