//! A worker that writes a durable event log line by line and then hangs, so a
//! test can `kill -9` it in the middle of a step.
//!
//! Usage: agentd-crash-worker <log.jsonl> <effects.txt>

use std::io::Write;
use std::process::ExitCode;

use agentd::recovery::{RecoveryEvent, RecoveryKind};
use nox_core::LifecycleState;

fn write_event(file: &mut std::fs::File, event: &RecoveryEvent) {
    let line = serde_json::to_string(event).expect("serialize");
    // One object per line, flushed immediately: a kill loses at most the last
    // line, never an earlier one.
    writeln!(file, "{line}").expect("write line");
    file.flush().expect("flush");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: agentd-crash-worker <log.jsonl> <effects.txt>");
        return ExitCode::from(64);
    }
    let log_path = &args[0];
    let effects_path = &args[1];

    let mut log = std::fs::File::create(log_path).expect("create log");
    let mut effects = std::fs::File::create(effects_path).expect("create effects");

    let mut seq = 0u64;
    let mut emit = |kind: RecoveryKind, log: &mut std::fs::File| {
        seq += 1;
        let event = RecoveryEvent {
            seq,
            instance_id: "inst-1".to_string(),
            kind,
        };
        write_event(log, &event);
        seq
    };

    emit(
        RecoveryKind::Created {
            principal_id: "p-thinking".to_string(),
            session_id: "sess-1".to_string(),
            depth_remaining: 2,
        },
        &mut log,
    );
    emit(
        RecoveryKind::Transitioned {
            to: LifecycleState::Admitted,
        },
        &mut log,
    );
    emit(
        RecoveryKind::Transitioned {
            to: LifecycleState::Running,
        },
        &mut log,
    );

    // Step 1: intent, effect, outcome.
    emit(
        RecoveryKind::StepStarted {
            step_id: "step-1".to_string(),
            idempotency_key: "key-1".to_string(),
        },
        &mut log,
    );
    writeln!(effects, "step-1").expect("effect 1");
    effects.flush().expect("flush effects");
    emit(
        RecoveryKind::StepCompleted {
            step_id: "step-1".to_string(),
            outcome_digest: "sha256:step-1-result".to_string(),
        },
        &mut log,
    );
    emit(
        RecoveryKind::BudgetCommitted {
            account: "acct-1".to_string(),
            money_micro_usd: 300,
        },
        &mut log,
    );

    // Step 2: intent recorded, then the process hangs mid-effect so a kill
    // leaves an in-flight step.
    emit(
        RecoveryKind::StepStarted {
            step_id: "step-2".to_string(),
            idempotency_key: "key-2".to_string(),
        },
        &mut log,
    );

    // Announce readiness on stdout for the test that waits on the log, then
    // block forever. The test kills this process.
    println!("hung-in-step-2");
    let _ = std::io::stdout().flush();
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
