use std::path::PathBuf;
use std::thread;

use safetyd::{handle, plane_for, role_allows, Plane, Registry, Role, Server};
use nox_ipc::{
    peer_cred, read_reply, write_frame, Envelope, IpcError, Reply, ENVELOPE_SCHEMA_VERSION,
};

fn temp_socket(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "nox-t42-{tag}-{}-{}-{}.sock",
        std::process::id(),
        n,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn envelope(principal: &str, session: &str, action: &str) -> Envelope {
    Envelope {
        schema_version: ENVELOPE_SCHEMA_VERSION,
        request_id: format!("req-{action}-{session}"),
        trace_id: "trace-t42".to_string(),
        principal_id: principal.to_string(),
        instance_id: "inst-1".to_string(),
        session_id: session.to_string(),
        sequence: 1,
        capability_handle: None,
        budget_account_id: None,
        idempotency_key: None,
        action: action.to_string(),
        payload: serde_json::json!({}),
    }
}

#[test]
fn plane_and_role_matrix() {
    assert_eq!(plane_for("authorize"), Plane::Execution);
    assert_eq!(plane_for("request_caps"), Plane::Orchestration);
    assert_eq!(plane_for("grant_root_capability"), Plane::Management);
    assert_eq!(plane_for("query_events"), Plane::Audit);
    assert_eq!(plane_for("nonsense"), Plane::Unknown);

    // Thinking (orchestrator) cannot reach the management plane.
    assert!(!role_allows(Role::Orchestrator, Plane::Management));
    assert!(role_allows(Role::Orchestrator, Plane::Orchestration));
    // An executor cannot ask for capabilities.
    assert!(!role_allows(Role::Executor, Plane::Orchestration));
    // An auditor is read-only.
    assert!(role_allows(Role::Auditor, Plane::Audit));
    assert!(!role_allows(Role::Auditor, Plane::Execution));
    // Admin reaches everything known.
    assert!(role_allows(Role::Admin, Plane::Management));
}

#[test]
fn forged_principal_is_refused_before_the_action_runs() {
    // T42 bug confirmation: the first implementation trusted `principal_id`
    // from the body. Now the kernel pid decides.
    let mut registry = Registry::new();
    let me = std::process::id() as i32;
    registry.register(me, "p-thinking", Role::Orchestrator);
    let cred = nox_ipc::PeerCred {
        pid: me,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
    };

    let forged = envelope("p-safety", "s-forged", "authorize");
    let reply = handle(&registry, &cred, &forged);
    match reply {
        Reply::Rejected {
            error: IpcError::ForgedPrincipal { claimed, actual },
        } => {
            assert_eq!(claimed, "p-safety");
            assert_eq!(actual, "p-thinking");
        }
        other => panic!("forged principal must be refused, got {other:?}"),
    }
}

#[test]
fn unregistered_process_is_refused() {
    let registry = Registry::new();
    let cred = nox_ipc::PeerCred {
        pid: 999_999,
        uid: 1000,
        gid: 1000,
    };
    let reply = handle(&registry, &cred, &envelope("p-thinking", "s1", "authorize"));
    assert!(matches!(
        reply,
        Reply::Rejected {
            error: IpcError::UnregisteredPeer { .. }
        }
    ));
}

#[test]
fn role_cannot_reach_another_plane() {
    let mut registry = Registry::new();
    let me = std::process::id() as i32;
    registry.register(me, "p-thinking", Role::Orchestrator);
    let cred = nox_ipc::PeerCred {
        pid: me,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
    };
    // Thinking tries the management plane: grant itself a root capability.
    let reply = handle(
        &registry,
        &cred,
        &envelope("p-thinking", "s1", "grant_root_capability"),
    );
    match reply {
        Reply::Rejected { error } => {
            let text = format!("{error:?}");
            assert!(text.contains("may not use"), "got {text}");
        }
        other => panic!("cross-plane request must be refused, got {other:?}"),
    }
}

#[test]
fn registered_process_gets_a_real_socket_answer() {
    let socket = temp_socket("serve");
    let mut registry = Registry::new();
    let me = std::process::id() as i32;
    registry.register(me, "p-thinking", Role::Orchestrator);
    let server = Server::bind(&socket, registry).expect("bind");

    let health = server.health();
    assert!(health.bound);
    assert_eq!(health.registrations, 1);

    let path = socket.clone();
    let client = thread::spawn(move || {
        let mut stream = std::os::unix::net::UnixStream::connect(&path).expect("connect");
        write_frame(&mut stream, &envelope("p-thinking", "s1", "request_caps")).expect("write");
        read_reply(&mut stream).expect("reply")
    });

    let served = server.serve_one().expect("serve one");
    assert!(matches!(served, Reply::Accepted { .. }));

    let reply = client.join().unwrap();
    match reply {
        Reply::Accepted { request_id, .. } => assert_eq!(request_id, "req-request_caps-s1"),
        other => panic!("expected accept, got {other:?}"),
    }
}

#[test]
fn socket_is_removed_when_the_daemon_drops() {
    let socket = temp_socket("drop");
    let registry = Registry::new();
    {
        let _server = Server::bind(&socket, registry).expect("bind");
        assert!(socket.exists());
    }
    assert!(!socket.exists(), "socket must be cleaned up");
}

#[test]
fn peer_cred_is_read_from_the_kernel() {
    let socket = temp_socket("cred");
    let registry = Registry::new();
    let server = Server::bind(&socket, registry).expect("bind");
    let expected_pid = std::process::id() as i32;

    // Connect first, then read the credential from the accepted socket. No
    // frame is written, so neither side can block on a full socket buffer.
    let client = std::os::unix::net::UnixStream::connect(server.socket_path()).expect("connect");
    let (stream, _) = server.accept_for_test().expect("accept");
    let cred = peer_cred(&stream).expect("cred");
    assert_eq!(cred.pid, expected_pid, "peer pid must be the real process");
    drop(client);
    drop(stream);
}
