//! safetyd: the trusted computing base for authority.
//!
//! Independent process. Holds the capability registry, revocation epochs and
//! (from T45) the budget ledger. The caller's identity comes from the kernel
//! (`SO_PEERCRED`), never from the request body: a request that claims another
//! principal is refused even when the frame is otherwise valid.
//!
//! The daemon never asks a model to decide authorization. Deterministic code
//! and Cedar only.

use std::collections::HashMap;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use nox_ipc::{
    authenticate, peer_cred, read_frame, write_reply, Envelope, IpcError, PeerCred,
    PrincipalRegistry, Reply,
};
use serde::{Deserialize, Serialize};

pub mod approval;
pub mod audit;
pub mod landlock;
pub mod launcher;
pub mod ledger;
pub mod pipeline;
pub mod registry;

/// Roles. A role decides which interface a caller may reach.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Human or installer: the management plane.
    Admin,
    /// agentd, on behalf of Thinking.
    Orchestrator,
    /// toolbroker/modeld/deviced: the execution plane.
    Executor,
    /// Read-only audit.
    Auditor,
}

/// One registered caller. Registration binds a kernel pid to a principal and a
/// role; the pid is the identity, not the claimed name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration {
    pub pid: i32,
    pub principal_id: String,
    pub role: Role,
}

/// The daemon's authority table.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    by_pid: HashMap<i32, Registration>,
    /// Extra principal bindings used by tests and by the instance registry.
    principals: PrincipalRegistry,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, pid: i32, principal_id: impl Into<String>, role: Role) {
        let principal_id = principal_id.into();
        self.principals.register(pid, principal_id.clone());
        self.by_pid.insert(
            pid,
            Registration {
                pid,
                principal_id,
                role,
            },
        );
    }

    pub fn lookup(&self, pid: i32) -> Option<&Registration> {
        self.by_pid.get(&pid)
    }

    pub fn principal_registry(&self) -> &PrincipalRegistry {
        &self.principals
    }
}

/// A parsed request. The action decides which plane is used; the role check
/// happens before the action is looked at.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub envelope: Envelope,
}

/// What safetyd answers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok { detail: String },
    Denied { reason: String, invariant: Option<String> },
}

/// Map an action name to the plane it belongs to.
pub fn plane_for(action: &str) -> Plane {
    match action {
        "grant_root_capability"
        | "revoke_root"
        | "freeze_account"
        | "load_policy"
        | "approve" => Plane::Management,
        "request_caps" | "delegate" | "spawn_authorize" | "suspend_instance" => Plane::Orchestration,
        "authorize" | "commit_budget" | "release_budget" | "heartbeat_lease" => Plane::Execution,
        "query_events" | "export_audit_bundle" | "verify_hash_chain" => Plane::Audit,
        _ => Plane::Unknown,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plane {
    Management,
    Orchestration,
    Execution,
    Audit,
    Unknown,
}

/// Does this role reach this plane? Management is admin-only; the execution
/// plane is executor-only; audit is read-only for auditors and admins.
pub fn role_allows(role: Role, plane: Plane) -> bool {
    match (role, plane) {
        (Role::Admin, _) => plane != Plane::Unknown,
        (Role::Orchestrator, Plane::Orchestration) => true,
        (Role::Executor, Plane::Execution) => true,
        (Role::Auditor, Plane::Audit) => true,
        (_, Plane::Unknown) => false,
        _ => false,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServeError {
    Io(String),
    Ipc(IpcError),
}

impl From<io::Error> for ServeError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

impl From<IpcError> for ServeError {
    fn from(e: IpcError) -> Self {
        Self::Ipc(e)
    }
}

/// Handle one authenticated request.
pub fn handle(registry: &Registry, cred: &PeerCred, request: &Envelope) -> Reply {
    // 1. Kernel identity, then body identity. A forged principal is refused
    //    before the action is even read.
    if let Err(err) = authenticate(request, cred, registry.principal_registry()) {
        return Reply::Rejected { error: err };
    }
    let registration = match registry.lookup(cred.pid) {
        Some(r) => r,
        None => {
            return Reply::Rejected {
                error: IpcError::UnregisteredPeer { pid: cred.pid },
            }
        }
    };

    // 2. Plane and role.
    let plane = plane_for(&request.action);
    if plane == Plane::Unknown {
        return Reply::Rejected {
            error: IpcError::MalformedFrame {
                detail: format!("unknown action `{}`", request.action),
            },
        };
    }
    if !role_allows(registration.role, plane) {
        return Reply::Rejected {
            error: IpcError::MalformedFrame {
                detail: format!(
                    "role {:?} may not use the {:?} plane (action `{}`)",
                    registration.role, plane, request.action
                ),
            },
        };
    }

    Reply::Accepted {
        request_id: request.request_id.clone(),
        sequence: request.sequence,
    }
}

/// A running safetyd: one listener, one socket file, a registry.
pub struct Server {
    listener: UnixListener,
    socket_path: PathBuf,
    registry: Registry,
}

impl Server {
    pub fn bind(socket_path: impl Into<PathBuf>, registry: Registry) -> io::Result<Self> {
        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // A stale socket from a crashed daemon must not block startup.
        if socket_path.exists() {
            std::fs::remove_file(&socket_path)?;
        }
        let listener = UnixListener::bind(&socket_path)?;
        Ok(Self {
            listener,
            socket_path,
            registry,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    /// Test-only access to the listener, so a test can inspect the kernel's
    /// peer credential of a real accepted connection.
    #[doc(hidden)]
    pub fn accept_for_test(&self) -> io::Result<(UnixStream, std::os::unix::net::SocketAddr)> {
        self.listener.accept()
    }

    /// Accept one connection and answer one frame. Used by tests and by the
    /// accept loop.
    pub fn serve_one(&self) -> Result<Reply, ServeError> {
        let (mut stream, _) = self.listener.accept()?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        let cred = peer_cred(&stream)?;
        let envelope = read_frame(&mut stream)?;
        let reply = handle(&self.registry, &cred, &envelope);
        write_reply(&mut stream, &reply)?;
        Ok(reply)
    }

    /// Health check: the socket is bound and the registry answers a known pid.
    pub fn health(&self) -> Health {
        Health {
            socket: self.socket_path.display().to_string(),
            bound: self.socket_path.exists(),
            registrations: self.registry.by_pid.len(),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub socket: String,
    pub bound: bool,
    pub registrations: usize,
}

/// Bind a client stream to a principal through the kernel.
pub fn connect_and_identify(socket: &Path) -> io::Result<(UnixStream, PeerCred)> {
    let stream = UnixStream::connect(socket)?;
    let cred = peer_cred(&stream).map_err(|e| io::Error::other(format!("{e:?}")))?;
    Ok((stream, cred))
}
