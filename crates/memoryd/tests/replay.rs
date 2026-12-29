//! T64: a snapshot plus the tail equals a full replay, and a stale or
//! mismatched snapshot is refused rather than silently resumed.

use std::sync::atomic::{AtomicU64, Ordering};

use memoryd::log::{simple_event, EventLog};
use memoryd::replay::{
    compact, replay, replay_from, snapshot, snapshot_matches_full_replay, ReplayError, Snapshot,
    SNAPSHOT_SCHEMA_VERSION,
};
use nox_events::EventType;
static N: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "nox-t64-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

struct Fixture {
    root: std::path::PathBuf,
    log: EventLog,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A log with mixed event types, an episode, a budget charge, a capability and
/// a deletion: enough fields that a snapshot that forgot one would fail the
/// equality check.
fn fixture(tag: &str, events: usize) -> Fixture {
    let root = scratch(tag);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let mut log = EventLog::open(root.join("log.db")).unwrap();
    for i in 0..events {
        let (event_type, digest) = match i % 5 {
            0 => (EventType::GoalStated, None),
            1 => (EventType::ModelCalled, None),
            2 => (EventType::CapabilityGranted, None),
            3 => (EventType::ArtifactProduced, Some(format!("sha256:obj-{i}"))),
            _ => (EventType::MemoryDeleted, Some(format!("sha256:deleted-{i}"))),
        };
        let mut event = simple_event(&format!("evt-{i}"), event_type);
        event.episode_id = format!("ep-{}", i % 2);
        event.payload_object_digest = digest;
        if matches!(event_type, EventType::ModelCalled) {
            event.budget_account_id = Some("acct-1".to_string());
        }
        if matches!(event_type, EventType::CapabilityGranted) {
            event.capability_ref = Some(format!("cap-{i}"));
        }
        log.append(event, 100 + i as u64).unwrap();
    }
    Fixture { root, log }
}

#[test]
fn a_snapshot_plus_the_tail_equals_a_full_replay() {
    // T64 bug confirmation: the first snapshot stored only the object roots, so
    // resuming from it lost budget charges and tombstones and looked consistent
    // until a deletion was resurrected. The equality check catches that.
    let mut f = fixture("tail", 20);
    let snap = snapshot(&f.log, 200).unwrap();
    assert_eq!(snap.seq, 20);

    // More events after the snapshot.
    for i in 20..25 {
        let mut event = simple_event(&format!("evt-{i}"), EventType::ModelCalled);
        event.episode_id = "ep-1".to_string();
        event.budget_account_id = Some("acct-1".to_string());
        f.log.append(event, 300 + i as u64).unwrap();
    }

    let full = replay(&f.log).unwrap();
    let resumed = replay_from(&f.log, &snap).unwrap();
    assert_eq!(resumed, full, "snapshot + tail must equal full replay");
    assert_eq!(full.budget_charges["acct-1"], 9);
    assert_eq!(full.last_seq, 25);
    assert!(!full.tombstones.is_empty());
}

#[test]
fn a_snapshot_of_the_head_matches_a_full_replay() {
    let f = fixture("head", 12);
    let snap = snapshot(&f.log, 200).unwrap();
    assert!(snapshot_matches_full_replay(&f.log, &snap));
    assert_eq!(snap.chain_hash, f.log.get(12).unwrap().unwrap().event_hash);
}

#[test]
fn a_stale_snapshot_is_refused_not_silently_resumed() {
    let f = fixture("stale", 10);
    let mut snap = snapshot(&f.log, 200).unwrap();
    snap.chain_hash = "sha256:forged".to_string();
    let err = replay_from(&f.log, &snap).unwrap_err();
    assert_eq!(err, ReplayError::StaleSnapshot { seq: 10 });
}

#[test]
fn a_snapshot_past_the_log_end_is_refused() {
    let f = fixture("beyond", 5);
    let mut snap = snapshot(&f.log, 200).unwrap();
    snap.seq = 99;
    let err = replay_from(&f.log, &snap).unwrap_err();
    assert_eq!(
        err,
        ReplayError::SnapshotBeyondLog { seq: 99, len: 5 }
    );
}

#[test]
fn a_snapshot_from_a_newer_schema_is_refused() {
    let f = fixture("schema", 3);
    let mut snap = snapshot(&f.log, 200).unwrap();
    snap.schema_version = SNAPSHOT_SCHEMA_VERSION + 1;
    let err = replay_from(&f.log, &snap).unwrap_err();
    assert_eq!(
        err,
        ReplayError::SchemaTooNew {
            found: SNAPSHOT_SCHEMA_VERSION + 1,
            supported: SNAPSHOT_SCHEMA_VERSION
        }
    );
}

#[test]
fn replay_refuses_a_tampered_log() {
    let mut f = fixture("tamper", 8);
    // Rewrite an event payload directly in the database.
    {
        let conn = rusqlite::Connection::open(f.root.join("log.db")).unwrap();
        conn.execute(
            "UPDATE events SET payload = replace(payload, 'evt-3', 'evt-evil') WHERE seq = 4",
            [],
        )
        .unwrap();
    }
    let err = replay(&f.log).unwrap_err();
    match err {
        ReplayError::BrokenChain(_) => {}
        other => panic!("expected a broken chain, got {other:?}"),
    }
    let _ = &mut f.log;
}

#[test]
fn a_compaction_snapshot_keeps_the_cold_log_and_tombstones() {
    let f = fixture("compact", 15);
    let snap = compact(&f.log, 200).unwrap();
    assert!(snap.compaction_point);
    assert_eq!(f.log.len().unwrap(), 15, "compaction must not delete the log");
    assert!(!snap.projection.tombstones.is_empty());
    assert!(snap
        .projection
        .tombstones
        .iter()
        .all(|d| snap.projection.is_tombstoned(d)));
}

#[test]
fn an_empty_log_snapshots_at_genesis() {
    let f = fixture("empty", 0);
    let snap: Snapshot = snapshot(&f.log, 200).unwrap();
    assert_eq!(snap.seq, 0);
    assert_eq!(snap.chain_hash, nox_events::GENESIS_HASH);
    assert_eq!(replay_from(&f.log, &snap).unwrap(), snap.projection);
}
