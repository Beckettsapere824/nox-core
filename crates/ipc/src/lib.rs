//! Nox IPC: request envelope, length-prefixed framing, peer credentials,
//! principal binding and replay protection.
//!
//! Security rule from design/03 §5.2: the caller principal is taken from
//! `SO_PEERCRED`, never from the request body. A body that claims another
//! principal is rejected even when the frame is otherwise well formed.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize};

/// Maximum accepted frame body. A larger frame is a protocol violation.
pub const MAX_FRAME_BYTES: u32 = 1 << 20;

/// Current envelope schema version. Bump only with a migration.
pub const ENVELOPE_SCHEMA_VERSION: u16 = 1;

/// Common request envelope. Field names are system ABI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub schema_version: u16,
    pub request_id: String,
    pub trace_id: String,
    pub principal_id: String,
    pub instance_id: String,
    pub session_id: String,
    /// Monotonic per session. The first frame of a session must be 1.
    pub sequence: u64,
    pub capability_handle: Option<String>,
    pub budget_account_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub action: String,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum IpcError {
    FrameTooLarge { declared: u32, limit: u32 },
    EmptyFrame,
    MalformedFrame { detail: String },
    SchemaVersion { got: u16, expected: u16 },
    PeerCredentials { detail: String },
    UnregisteredPeer { pid: i32 },
    ForgedPrincipal { claimed: String, actual: String },
    SessionOwnedByOtherPrincipal {
        session_id: String,
        owner: String,
        caller: String,
    },
    SequenceOutOfOrder {
        session_id: String,
        expected: u64,
        got: u64,
    },
    DuplicateRequest { request_id: String },
}

/// Linux peer credentials of a connected Unix socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Read `SO_PEERCRED` for a connected stream.
pub fn peer_cred(stream: &UnixStream) -> Result<PeerCred, IpcError> {
    use std::os::unix::io::AsRawFd;

    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: fd is owned by `stream`, the pointer is valid for `len` bytes,
    // and the kernel writes a `ucred` for SO_PEERCRED on Linux.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(IpcError::PeerCredentials {
            detail: io::Error::last_os_error().to_string(),
        });
    }
    Ok(PeerCred {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Registered processes. A principal is only reachable through its own pid.
#[derive(Clone, Debug, Default)]
pub struct PrincipalRegistry {
    by_pid: HashMap<i32, String>,
}

impl PrincipalRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, pid: i32, principal_id: impl Into<String>) {
        self.by_pid.insert(pid, principal_id.into());
    }

    pub fn resolve(&self, cred: &PeerCred) -> Option<&str> {
        self.by_pid.get(&cred.pid).map(String::as_str)
    }
}

/// Authenticate a frame against the kernel-reported peer identity.
pub fn authenticate(
    envelope: &Envelope,
    cred: &PeerCred,
    registry: &PrincipalRegistry,
) -> Result<(), IpcError> {
    if envelope.schema_version != ENVELOPE_SCHEMA_VERSION {
        return Err(IpcError::SchemaVersion {
            got: envelope.schema_version,
            expected: ENVELOPE_SCHEMA_VERSION,
        });
    }
    let actual = registry
        .resolve(cred)
        .ok_or(IpcError::UnregisteredPeer { pid: cred.pid })?;
    if actual != envelope.principal_id {
        return Err(IpcError::ForgedPrincipal {
            claimed: envelope.principal_id.clone(),
            actual: actual.to_string(),
        });
    }
    Ok(())
}

/// Per-session sequence and session ownership guard.
#[derive(Clone, Debug, Default)]
pub struct ReplayGuard {
    session_owner: HashMap<String, String>,
    last_sequence: HashMap<String, u64>,
    seen_requests: HashMap<String, ()>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn accept(&mut self, envelope: &Envelope) -> Result<(), IpcError> {
        // Session ownership: a session belongs to the principal that opened it.
        match self.session_owner.get(&envelope.session_id) {
            Some(owner) if owner != &envelope.principal_id => {
                return Err(IpcError::SessionOwnedByOtherPrincipal {
                    session_id: envelope.session_id.clone(),
                    owner: owner.clone(),
                    caller: envelope.principal_id.clone(),
                });
            }
            Some(_) => {}
            None => {
                self.session_owner
                    .insert(envelope.session_id.clone(), envelope.principal_id.clone());
            }
        }

        if self.seen_requests.contains_key(&envelope.request_id) {
            return Err(IpcError::DuplicateRequest {
                request_id: envelope.request_id.clone(),
            });
        }

        let expected = self
            .last_sequence
            .get(&envelope.session_id)
            .copied()
            .unwrap_or(0)
            + 1;
        if envelope.sequence != expected {
            return Err(IpcError::SequenceOutOfOrder {
                session_id: envelope.session_id.clone(),
                expected,
                got: envelope.sequence,
            });
        }

        self.last_sequence
            .insert(envelope.session_id.clone(), envelope.sequence);
        self.seen_requests
            .insert(envelope.request_id.clone(), ());
        Ok(())
    }
}

/// Write one length-prefixed frame (u32 big endian + JSON body).
pub fn write_frame(stream: &mut UnixStream, envelope: &Envelope) -> io::Result<()> {
    let body = serde_json::to_vec(envelope)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() as u64 > MAX_FRAME_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame body exceeds limit",
        ));
    }
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

/// Read one length-prefixed frame body without interpreting it.
pub fn read_body(stream: &mut UnixStream) -> Result<Vec<u8>, IpcError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| IpcError::MalformedFrame {
            detail: e.to_string(),
        })?;
    let declared = u32::from_be_bytes(len_buf);
    if declared == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if declared > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            declared,
            limit: MAX_FRAME_BYTES,
        });
    }
    let mut body = vec![0u8; declared as usize];
    stream
        .read_exact(&mut body)
        .map_err(|e| IpcError::MalformedFrame {
            detail: e.to_string(),
        })?;
    Ok(body)
}

/// Write a raw JSON body as one length-prefixed frame.
pub fn write_body(stream: &mut UnixStream, body: &[u8]) -> io::Result<()> {
    if body.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty body"));
    }
    if body.len() as u64 > MAX_FRAME_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame body exceeds limit",
        ));
    }
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Read one length-prefixed frame as a request envelope.
pub fn read_frame(stream: &mut UnixStream) -> Result<Envelope, IpcError> {
    let body = read_body(stream)?;
    serde_json::from_slice(&body).map_err(|e| IpcError::MalformedFrame {
        detail: e.to_string(),
    })
}

/// Read one length-prefixed frame as a server reply.
pub fn read_reply(stream: &mut UnixStream) -> Result<Reply, IpcError> {
    let body = read_body(stream)?;
    serde_json::from_slice(&body).map_err(|e| IpcError::MalformedFrame {
        detail: e.to_string(),
    })
}

/// Write a reply as one length-prefixed frame.
pub fn write_reply(stream: &mut UnixStream, reply: &Reply) -> io::Result<()> {
    let body = serde_json::to_vec(reply)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_body(stream, &body)
}

/// Server-side reply frame.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Reply {
    Accepted { request_id: String, sequence: u64 },
    Rejected { error: IpcError },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(principal: &str, session: &str, sequence: u64) -> Envelope {
        Envelope {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            request_id: format!("req-{session}-{sequence}"),
            trace_id: "trace-1".to_string(),
            principal_id: principal.to_string(),
            instance_id: "inst-1".to_string(),
            session_id: session.to_string(),
            sequence,
            capability_handle: Some("cap-1".to_string()),
            budget_account_id: Some("acct-1".to_string()),
            idempotency_key: Some("idem-1".to_string()),
            action: "spawn".to_string(),
            payload: serde_json::json!({"program": "coder"}),
        }
    }

    #[test]
    fn forged_principal_is_rejected() {
        let mut registry = PrincipalRegistry::new();
        registry.register(1000, "p-coding");
        let cred = PeerCred {
            pid: 1000,
            uid: 1000,
            gid: 1000,
        };
        let err = authenticate(&envelope("p-thinking", "s1", 1), &cred, &registry).unwrap_err();
        assert_eq!(
            err,
            IpcError::ForgedPrincipal {
                claimed: "p-thinking".to_string(),
                actual: "p-coding".to_string(),
            }
        );
    }

    #[test]
    fn unregistered_pid_is_rejected() {
        let registry = PrincipalRegistry::new();
        let cred = PeerCred {
            pid: 4242,
            uid: 1000,
            gid: 1000,
        };
        assert_eq!(
            authenticate(&envelope("p-coding", "s1", 1), &cred, &registry).unwrap_err(),
            IpcError::UnregisteredPeer { pid: 4242 }
        );
    }

    #[test]
    fn replay_is_rejected() {
        let mut guard = ReplayGuard::new();
        let first = envelope("p-thinking", "s1", 1);
        guard.accept(&first).unwrap();
        assert_eq!(
            guard.accept(&first).unwrap_err(),
            IpcError::DuplicateRequest {
                request_id: first.request_id.clone()
            }
        );
    }

    #[test]
    fn out_of_order_sequence_is_rejected() {
        let mut guard = ReplayGuard::new();
        guard.accept(&envelope("p-thinking", "s1", 1)).unwrap();
        assert_eq!(
            guard.accept(&envelope("p-thinking", "s1", 3)).unwrap_err(),
            IpcError::SequenceOutOfOrder {
                session_id: "s1".to_string(),
                expected: 2,
                got: 3,
            }
        );
    }

    #[test]
    fn cross_session_reuse_is_rejected() {
        let mut guard = ReplayGuard::new();
        guard.accept(&envelope("p-thinking", "s1", 1)).unwrap();
        // A second principal cannot continue another principal's session.
        assert_eq!(
            guard
                .accept(&envelope("p-coding", "s1", 2))
                .unwrap_err(),
            IpcError::SessionOwnedByOtherPrincipal {
                session_id: "s1".to_string(),
                owner: "p-thinking".to_string(),
                caller: "p-coding".to_string(),
            }
        );
    }
}
