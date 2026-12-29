//! Real-run check for T64: snapshot a real log on disk, append more events,
//! and print whether snapshot + tail equals a full replay.
//!
//! `--stale` corrupts the snapshot's chain hash, so the run shows the refusal
//! instead of a silent resume.
//!
//! Usage: memoryd-replay-demo [--stale] <dir>

use std::process::ExitCode;

use memoryd::log::{simple_event, EventLog};
use memoryd::replay::{compact, replay, replay_from, snapshot};
use nox_events::EventType;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stale = args.iter().any(|a| a == "--stale");
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "memoryd-replay-demo".to_string());
    match run(&dir, stale) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: &str, stale: bool) -> Result<(), String> {
    let root = std::path::PathBuf::from(dir);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;

    let mut log = EventLog::open(root.join("log.db")).map_err(|e| format!("{e:?}"))?;

    let append = |log: &mut EventLog, i: usize| -> Result<(), String> {
        let (event_type, digest) = match i % 4 {
            0 => (EventType::GoalStated, None),
            1 => (EventType::ModelCalled, None),
            2 => (EventType::ArtifactProduced, Some(format!("sha256:obj-{i}"))),
            _ => (EventType::MemoryDeleted, Some(format!("sha256:gone-{i}"))),
        };
        let mut event = simple_event(&format!("evt-{i}"), event_type);
        event.episode_id = "ep-1".to_string();
        event.payload_object_digest = digest;
        if matches!(event_type, EventType::ModelCalled) {
            event.budget_account_id = Some("acct-1".to_string());
        }
        log.append(event, 100 + i as u64).map_err(|e| format!("{e:?}"))?;
        Ok(())
    };

    for i in 0..16 {
        append(&mut log, i)?;
    }

    let mut snap = snapshot(&log, 200).map_err(|e| format!("{e:?}"))?;
    println!("snapshot_seq: {}", snap.seq);
    println!("snapshot_chain_hash: {}", snap.chain_hash);
    println!("snapshot_tombstones: {}", snap.projection.tombstones.len());

    for i in 16..22 {
        append(&mut log, i)?;
    }

    let full = replay(&log).map_err(|e| format!("{e:?}"))?;
    println!("full_last_seq: {}", full.last_seq);
    println!("full_tombstones: {}", full.tombstones.len());
    println!("full_budget_charges: {}", full.budget_charges.get("acct-1").copied().unwrap_or(0));

    if stale {
        snap.chain_hash = "sha256:forged".to_string();
    }

    match replay_from(&log, &snap) {
        Ok(resumed) => {
            println!("resume_ok: true");
            println!("snapshot_plus_tail_equals_full: {}", resumed == full);
        }
        Err(e) => {
            println!("resume_ok: false");
            println!("resume_refusal: {e:?}");
            println!("snapshot_plus_tail_equals_full: false");
        }
    }

    let compacted = compact(&log, 300).map_err(|e| format!("{e:?}"))?;
    println!(
        "compaction_point: {} log_still_has: {} events",
        compacted.compaction_point,
        log.len().map_err(|e| format!("{e:?}"))?
    );

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
