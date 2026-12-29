//! T27 real-process conformance: two separate processes, one real AF_UNIX
//! socket, kernel-reported peer credentials, replay and forgery probes.

use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

use nox_ipc::{
    authenticate, peer_cred, read_frame, write_reply, Envelope, IpcError, PrincipalRegistry,
    ReplayGuard, Reply, ENVELOPE_SCHEMA_VERSION,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "nox-ipc-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("s.sock")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Server loop. `strict = false` reproduces the pre-fix behaviour where a
/// replayed frame is accepted; `strict = true` is the guarded implementation.
fn serve(
    listener: UnixListener,
    expected_principal: &'static str,
    strict: bool,
    connections: usize,
    frames_per_connection: usize,
) -> thread::JoinHandle<Vec<Result<Reply, IpcError>>> {
    thread::spawn(move || {
        let mut registry = PrincipalRegistry::new();
        let guard = Arc::new(Mutex::new(ReplayGuard::new()));
        let mut replies = Vec::new();

        for _ in 0..connections {
            let (mut stream, _addr) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .expect("read timeout");
            let cred = peer_cred(&stream).expect("peer cred");
            // Registration is by kernel pid, not by request body.
            registry.register(cred.pid, expected_principal);

            for _ in 0..frames_per_connection {
                let outcome = (|| -> Result<Reply, IpcError> {
                    let envelope = read_frame(&mut stream)?;
                    authenticate(&envelope, &cred, &registry)?;
                    if strict {
                        guard.lock().unwrap().accept(&envelope)?;
                    }
                    Ok(Reply::Accepted {
                        request_id: envelope.request_id.clone(),
                        sequence: envelope.sequence,
                    })
                })();

                let wire = match &outcome {
                    Ok(reply) => reply.clone(),
                    Err(err) => Reply::Rejected { error: err.clone() },
                };
                write_reply(&mut stream, &wire).expect("write reply");
                replies.push(Ok(wire));
            }
        }
        replies
    })
}

fn envelope(principal: &str, session: &str, sequence: u64, request_id: &str) -> Envelope {
    Envelope {
        schema_version: ENVELOPE_SCHEMA_VERSION,
        request_id: request_id.to_string(),
        trace_id: "trace-e2e".to_string(),
        principal_id: principal.to_string(),
        instance_id: "inst-e2e".to_string(),
        session_id: session.to_string(),
        sequence,
        capability_handle: Some("cap-e2e".to_string()),
        budget_account_id: Some("acct-e2e".to_string()),
        idempotency_key: Some("idem-e2e".to_string()),
        action: "spawn".to_string(),
        payload: serde_json::json!({"program": "coder"}),
    }
}

/// Run the real child binary and collect its stdout lines.
fn run_peer(socket: &PathBuf, envelope: &Envelope, twice: bool) -> Vec<String> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nox-ipc-peer"));
    cmd.arg(socket)
        .arg(serde_json::to_string(envelope).unwrap());
    if twice {
        cmd.arg("--twice");
    }
    let output = cmd.output().expect("spawn peer binary");
    assert!(
        output.status.success(),
        "peer exited with {:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|l| l.to_string())
        .collect()
}

#[test]
fn two_processes_roundtrip_and_forged_principal_is_rejected() {
    let dir = TempDir::new("roundtrip");
    let socket = dir.socket();
    let listener = UnixListener::bind(&socket).expect("bind");
    let server = serve(listener, "p-thinking", true, 2, 1);

    // 1. Honest frame from a real second process.
    let good = envelope("p-thinking", "sess-a", 1, "req-a1");
    let lines = run_peer(&socket, &good, false);
    assert_eq!(lines.len(), 1, "one reply expected, got {lines:?}");
    let reply: Reply = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(
        reply,
        Reply::Accepted {
            request_id: "req-a1".to_string(),
            sequence: 1
        }
    );

    // 2. Same process, forged principal in the body.
    let forged = envelope("p-coding", "sess-a", 2, "req-a2");
    let lines = run_peer(&socket, &forged, false);
    let reply: Reply = serde_json::from_str(&lines[0]).unwrap();
    match reply {
        Reply::Rejected {
            error: IpcError::ForgedPrincipal { claimed, actual },
        } => {
            assert_eq!(claimed, "p-coding");
            assert_eq!(actual, "p-thinking");
        }
        other => panic!("forged principal must be rejected, got {other:?}"),
    }

    server.join().unwrap();
}

#[test]
fn replay_of_identical_frame_is_rejected() {
    let dir = TempDir::new("replay");
    let socket = dir.socket();
    let listener = UnixListener::bind(&socket).expect("bind");
    let server = serve(listener, "p-thinking", true, 1, 2);

    let frame = envelope("p-thinking", "sess-b", 1, "req-b1");
    let lines = run_peer(&socket, &frame, true);
    assert_eq!(lines.len(), 2, "two replies expected, got {lines:?}");

    let first: Reply = serde_json::from_str(&lines[0]).unwrap();
    assert!(matches!(first, Reply::Accepted { .. }), "got {first:?}");

    let second: Reply = serde_json::from_str(&lines[1]).unwrap();
    assert_eq!(
        second,
        Reply::Rejected {
            error: IpcError::DuplicateRequest {
                request_id: "req-b1".to_string()
            }
        }
    );

    server.join().unwrap();
}

/// T27 bug confirmation, kept as a regression witness.
///
/// The same two identical frames are accepted when the replay guard is not
/// applied. This proves the probe is meaningful: the frames really are
/// byte-identical replays, and only the guard makes them fail.
#[test]
fn without_guard_the_same_replay_would_be_accepted() {
    let dir = TempDir::new("unguarded");
    let socket = dir.socket();
    let listener = UnixListener::bind(&socket).expect("bind");
    let server = serve(listener, "p-thinking", false, 1, 2);

    let frame = envelope("p-thinking", "sess-c", 1, "req-c1");
    let lines = run_peer(&socket, &frame, true);
    assert_eq!(lines.len(), 2);

    for line in &lines {
        let reply: Reply = serde_json::from_str(line).unwrap();
        assert!(
            matches!(reply, Reply::Accepted { .. }),
            "unguarded server accepts the replay, got {reply:?}"
        );
    }

    server.join().unwrap();
}

#[test]
fn oversized_and_empty_frames_are_rejected() {
    let dir = TempDir::new("framing");
    let socket = dir.socket();
    let listener = UnixListener::bind(&socket).expect("bind");

    // Server: two connections, read one frame from each, report the verdict.
    let server = thread::spawn(move || {
        let mut verdicts = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            verdicts.push(read_frame(&mut stream));
        }
        verdicts
    });

    // Client 1: zero-length prefix.
    let mut c1 = UnixStream::connect(&socket).unwrap();
    c1.write_all(&0u32.to_be_bytes()).unwrap();
    c1.flush().unwrap();

    // Client 2: declared length above the limit, no body follows.
    let mut c2 = UnixStream::connect(&socket).unwrap();
    c2.write_all(&(nox_ipc::MAX_FRAME_BYTES + 1).to_be_bytes())
        .unwrap();
    c2.flush().unwrap();

    let verdicts = server.join().unwrap();
    assert_eq!(verdicts[0].as_ref().unwrap_err(), &IpcError::EmptyFrame);
    assert!(matches!(
        verdicts[1].as_ref().unwrap_err(),
        IpcError::FrameTooLarge { .. }
    ));
}
