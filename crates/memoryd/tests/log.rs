//! T59: the event log survives a real process kill, verifies its hash chain,
//! and locates a tampered row by sequence number.
//!
//! The kill test uses a real child process, not a thread: the point is that the
//! SQLite connection dies without cleanup.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use memoryd::log::{simple_event, ChainBreak, EventLog, LogError};
use nox_events::EventType;

fn temp_db(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nox-t59-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("events.db")
}

#[test]
fn a_thousand_events_append_and_verify() {
    let path = temp_db("thousand");
    let mut log = EventLog::open(&path).unwrap();
    for i in 1..=1000 {
        log.append(simple_event(&format!("evt-{i}"), EventType::StepCompleted), 1_000 + i)
            .unwrap();
    }
    assert_eq!(log.len().unwrap(), 1000);
    log.verify().expect("a clean chain must verify");

    let (seq, hash) = log.head().unwrap();
    assert_eq!(seq, 1000);
    assert!(hash.starts_with("sha256:"));

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_tampered_row_is_located_by_sequence() {
    // T59 bug confirmation: the first version recomputed the hash from the row
    // and compared it to itself, so tampering was invisible.
    let path = temp_db("tamper");
    let mut log = EventLog::open(&path).unwrap();
    for i in 1..=50 {
        log.append(simple_event(&format!("evt-{i}"), EventType::StepCompleted), 1_000 + i)
            .unwrap();
    }
    log.verify().expect("clean before tampering");

    // Rewrite the payload of sequence 25 without updating its hash.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        let payload: String = conn
            .query_row("SELECT payload FROM events WHERE seq = 25", [], |r| r.get(0))
            .unwrap();
        let tampered = payload.replace("\"policy-1\"", "\"policy-evil\"");
        assert_ne!(payload, tampered, "the tamper must change the payload");
        conn.execute(
            "UPDATE events SET payload = ?1 WHERE seq = 25",
            rusqlite::params![tampered],
        )
        .unwrap();
    }

    let reopened = EventLog::open(&path).unwrap();
    let brk: ChainBreak = reopened.verify().expect_err("tamper must be detected");
    assert_eq!(brk.seq, 25, "the break must be located at the tampered row");
    assert_eq!(brk.kind, "hash_mismatch");

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_deleted_row_shows_as_a_sequence_gap() {
    let path = temp_db("gap");
    let mut log = EventLog::open(&path).unwrap();
    for i in 1..=10 {
        log.append(simple_event(&format!("evt-{i}"), EventType::StepCompleted), 1_000 + i)
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("DELETE FROM events WHERE seq = 6", []).unwrap();
    }
    let reopened = EventLog::open(&path).unwrap();
    let brk = reopened.verify().expect_err("a hole must be detected");
    assert_eq!(brk.seq, 6);
    assert_eq!(brk.kind, "sequence_gap");

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_killed_writer_leaves_a_consistent_log() {
    let path = temp_db("kill");
    let mut child = Command::new(env!("CARGO_BIN_EXE_memoryd-log-writer"))
        .arg(&path)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn writer");

    // Wait until the writer has appended a few events.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(log) = EventLog::open(&path) {
            if log.len().unwrap_or(0) >= 5 {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "writer never appended enough events");

    let pid = child.id();
    Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .expect("kill -9");
    let _ = child.wait();

    // Reopen and verify: a kill must not leave a half-written event.
    let log = EventLog::open(&path).expect("reopen after kill");
    let count = log.len().unwrap();
    assert!(count >= 5, "events written before the kill must survive: {count}");
    log.verify()
        .unwrap_or_else(|e| panic!("chain must verify after a kill: {e:?}"));

    // Every surviving row is a complete event.
    for seq in 1..=count {
        assert!(
            log.get(seq).unwrap().is_some(),
            "sequence {seq} must be readable"
        );
    }

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_checkpoint_can_verify_only_the_tail() {
    let path = temp_db("checkpoint");
    let mut log = EventLog::open(&path).unwrap();
    for i in 1..=20 {
        log.append(simple_event(&format!("evt-{i}"), EventType::StepCompleted), 1_000 + i)
            .unwrap();
    }
    let checkpoint = log.checkpoint(2_000).unwrap();
    assert_eq!(checkpoint.seq, 20);
    assert_eq!(checkpoint.object_count, 20);

    log.verify_from(&checkpoint).expect("a head checkpoint verifies");

    // Append more and verify from the earlier checkpoint.
    for i in 21..=25 {
        log.append(simple_event(&format!("evt-{i}"), EventType::StepCompleted), 1_000 + i)
            .unwrap();
    }
    log.verify_from(&checkpoint)
        .expect("the tail after a checkpoint must verify");

    let latest = log.latest_checkpoint().unwrap().expect("checkpoint");
    assert_eq!(latest.seq, 20);

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_checkpoint_that_does_not_match_its_row_is_a_break() {
    let path = temp_db("badcheckpoint");
    let mut log = EventLog::open(&path).unwrap();
    for i in 1..=5 {
        log.append(simple_event(&format!("evt-{i}"), EventType::StepCompleted), 1_000 + i)
            .unwrap();
    }
    let mut checkpoint = log.checkpoint(2_000).unwrap();
    checkpoint.hash = "sha256:0000".to_string();
    let brk = log.verify_from(&checkpoint).expect_err("bad checkpoint");
    assert_eq!(brk.kind, "checkpoint_mismatch");

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn two_writers_cannot_fork_the_chain() {
    // A single writer serializes sequence and link. Opening a second connection
    // and appending must extend the same chain rather than start a new one.
    let path = temp_db("twowriters");
    {
        let mut first = EventLog::open(&path).unwrap();
        first
            .append(simple_event("evt-1", EventType::StepCompleted), 1)
            .unwrap();
    }
    let mut second = EventLog::open(&path).unwrap();
    let seq = second
        .append(simple_event("evt-2", EventType::StepCompleted), 2)
        .unwrap();
    assert_eq!(seq, 2, "the second writer must continue the chain");
    second.verify().expect("the chain must stay linear");

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_newer_schema_is_refused_rather_than_half_read() {
    let path = temp_db("schema");
    {
        let mut log = EventLog::open(&path).unwrap();
        log.append(simple_event("evt-1", EventType::StepCompleted), 1)
            .unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE meta SET value = '99' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }
    match EventLog::open(&path) {
        Err(LogError::SchemaTooNew { found, supported }) => {
            assert_eq!(found, 99);
            assert_eq!(supported, memoryd::log::LOG_SCHEMA_VERSION);
        }
        Err(other) => panic!("a newer schema must be refused, got {other:?}"),
        Ok(_) => panic!("a newer schema must be refused, but the log opened"),
    }

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
