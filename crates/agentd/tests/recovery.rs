//! T57: a real process is killed mid-task and the recovery replays the log
//! without re-running a completed step and without resetting the budget.
//!
//! The worker is a real child process (`agentd-crash-worker`), not a thread: the
//! point is that the process holding the in-memory state is gone, and only the
//! on-disk log survives.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agentd::recovery::{resume_step, Recovery, RecoveryEvent, RecoveryKind};
use nox_core::LifecycleState;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nox-t57-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Read the JSONL log the worker wrote.
fn read_log(path: &PathBuf) -> Vec<RecoveryEvent> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid event line"))
        .collect()
}

#[test]
fn a_killed_worker_recovers_without_rerunning_completed_steps() {
    let dir = temp_dir("kill");
    let log_path = dir.join("events.jsonl");
    let effect_path = dir.join("effects.txt");

    // The worker writes: create, transition, step-started, step-completed,
    // budget-committed, then a second step-started and then it hangs so we can
    // kill it in the middle of the second step.
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentd-crash-worker"))
        .arg(&log_path)
        .arg(&effect_path)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn worker");

    // Wait until the worker has written its "about to hang" marker.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&log_path) {
            if text.contains("step_started") && text.matches("step_started").count() >= 2 {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "worker never reached the second step");

    // Kill it hard: no cleanup, no flush, exactly like a crash.
    let pid = child.id();
    Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .expect("kill -9");
    let status = child.wait().expect("wait");
    assert!(!status.success(), "the worker must have been killed");

    // Recovery reads only what reached the disk.
    let events = read_log(&log_path);
    assert!(events.len() >= 6, "log had {} events", events.len());
    let recovery = Recovery::replay(&events);
    assert!(
        recovery.is_clean(),
        "recovery must be clean, anomalies: {:?}",
        recovery.anomalies
    );

    let instance = recovery.instances.get("inst-1").expect("instance");
    assert_eq!(instance.principal_id, "p-thinking");
    assert_eq!(instance.state, LifecycleState::Running);

    // Step 1 completed before the crash: its effect must not run again.
    let done = recovery.step_already_done("inst-1", "step-1");
    assert!(done.is_some(), "step-1 must be recorded as completed");

    let effects_before = std::fs::read_to_string(&effect_path).unwrap_or_default();
    let count_before = effects_before.matches("step-1").count();
    assert_eq!(count_before, 1, "step-1 ran once before the crash");

    let mut ran = false;
    let resumed = resume_step(&recovery, "inst-1", "step-1", || {
        ran = true;
        "sha256:should-not-run".to_string()
    })
    .unwrap();
    assert!(!ran, "a completed step must not run its effect again");
    assert_eq!(resumed, done.unwrap().clone());

    // Step 2 was in flight: it must be reconciled, not blindly re-run.
    let open = recovery.steps_to_reconcile("inst-1");
    assert!(open.contains(&"step-2".to_string()), "open steps: {open:?}");
    let err = resume_step(&recovery, "inst-1", "step-2", || "x".to_string()).unwrap_err();
    assert!(err.contains("reconcile"), "error was {err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_budget_is_rebuilt_from_committed_amounts_not_reset() {
    // T57 bug confirmation: the first recovery re-created the account at its
    // limit, so a crash refunded everything spent.
    let events = vec![
        RecoveryEvent {
            seq: 1,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::Created {
                principal_id: "p-thinking".to_string(),
                session_id: "sess-1".to_string(),
                depth_remaining: 2,
            },
        },
        RecoveryEvent {
            seq: 2,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::BudgetCommitted {
                account: "acct-1".to_string(),
                money_micro_usd: 300,
            },
        },
        RecoveryEvent {
            seq: 3,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::BudgetCommitted {
                account: "acct-1".to_string(),
                money_micro_usd: 200,
            },
        },
    ];
    let recovery = Recovery::replay(&events);
    assert!(recovery.is_clean());
    assert_eq!(
        recovery.committed("acct-1"),
        500,
        "committed spend must survive the crash"
    );
    // The limit is not in the log, so recovery cannot invent available budget.
    assert_eq!(recovery.committed("never-used"), 0);
}

#[test]
fn a_sequence_gap_is_an_anomaly_not_a_silent_state() {
    let events = vec![
        RecoveryEvent {
            seq: 1,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::Created {
                principal_id: "p".to_string(),
                session_id: "s".to_string(),
                depth_remaining: 1,
            },
        },
        // seq 2 is missing.
        RecoveryEvent {
            seq: 3,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::Transitioned {
                to: LifecycleState::Running,
            },
        },
    ];
    let recovery = Recovery::replay(&events);
    assert!(!recovery.is_clean());
    assert!(recovery.anomalies[0].contains("sequence gap"));
    // The state did not advance past the hole.
    assert_eq!(
        recovery.instances.get("inst-1").unwrap().state,
        LifecycleState::Created
    );
}

#[test]
fn capabilities_are_rebuilt_from_the_log() {
    let events = vec![
        RecoveryEvent {
            seq: 1,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::Created {
                principal_id: "p".to_string(),
                session_id: "s".to_string(),
                depth_remaining: 1,
            },
        },
        RecoveryEvent {
            seq: 2,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::CapabilityGranted {
                capability_id: "cap-1".to_string(),
            },
        },
    ];
    let recovery = Recovery::replay(&events);
    assert_eq!(
        recovery.instances.get("inst-1").unwrap().capability_ids,
        vec!["cap-1"]
    );
}

#[test]
fn a_completed_step_replays_its_recorded_outcome_exactly() {
    let events = vec![
        RecoveryEvent {
            seq: 1,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::Created {
                principal_id: "p".to_string(),
                session_id: "s".to_string(),
                depth_remaining: 1,
            },
        },
        RecoveryEvent {
            seq: 2,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::StepStarted {
                step_id: "step-1".to_string(),
                idempotency_key: "k1".to_string(),
            },
        },
        RecoveryEvent {
            seq: 3,
            instance_id: "inst-1".to_string(),
            kind: RecoveryKind::StepCompleted {
                step_id: "step-1".to_string(),
                outcome_digest: "sha256:recorded".to_string(),
            },
        },
    ];
    let recovery = Recovery::replay(&events);
    let out = resume_step(&recovery, "inst-1", "step-1", || "sha256:new".to_string()).unwrap();
    assert_eq!(out, "sha256:recorded", "replay must return the recorded value");
    assert!(recovery.steps_to_reconcile("inst-1").is_empty());
}

#[test]
fn the_worker_writes_a_line_per_event_so_a_kill_cannot_truncate_earlier_ones() {
    // The log format is the durability mechanism: one JSON object per line,
    // flushed as written. A killed worker loses at most the last line.
    let dir = temp_dir("format");
    let log_path = dir.join("events.jsonl");
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentd-crash-worker"))
        .arg(&log_path)
        .arg(dir.join("effects.txt"))
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn");
    std::thread::sleep(Duration::from_millis(300));
    let _ = Command::new("kill")
        .args(["-9", &child.id().to_string()])
        .status();
    let _ = child.wait();

    let text = std::fs::read_to_string(&log_path).unwrap_or_default();
    let mut parsed = 0;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed_line: Result<RecoveryEvent, _> = serde_json::from_str(line);
        if parsed_line.is_ok() {
            parsed += 1;
        }
    }
    assert!(parsed >= 1, "at least one complete line must survive a kill");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Keep the writer import used even if the helper changes shape.
#[allow(dead_code)]
fn _flush_probe(mut w: impl Write) {
    let _ = w.flush();
}
