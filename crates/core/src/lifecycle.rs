use serde::{Deserialize, Serialize};

use crate::CoreError;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    Thinking,
    Coding,
    Safety,
    ExternalService,
    System,
}

/// Instance lifecycle from design/01 §2.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    Created,
    Admitted,
    Running,
    WaitingHuman,
    WaitingWorker,
    Suspended,
    Completing,
    Completed,
    Failing,
    Failed,
    Revoking,
    Revoked,
    Expired,
    Rejected,
}

impl LifecycleState {
    pub const ALL: [Self; 14] = [
        Self::Created,
        Self::Admitted,
        Self::Running,
        Self::WaitingHuman,
        Self::WaitingWorker,
        Self::Suspended,
        Self::Completing,
        Self::Completed,
        Self::Failing,
        Self::Failed,
        Self::Revoking,
        Self::Revoked,
        Self::Expired,
        Self::Rejected,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Revoked | Self::Expired | Self::Rejected
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Admitted => "admitted",
            Self::Running => "running",
            Self::WaitingHuman => "waiting_human",
            Self::WaitingWorker => "waiting_worker",
            Self::Suspended => "suspended",
            Self::Completing => "completing",
            Self::Completed => "completed",
            Self::Failing => "failing",
            Self::Failed => "failed",
            Self::Revoking => "revoking",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Rejected => "rejected",
        }
    }
}

/// Linux process is a disposable carrier, not a principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Starting,
    Running,
    Stopped,
    Killed,
}

/// Legal instance transitions from design/01 §2. Terminal states have no exit.
pub fn transition(from: LifecycleState, to: LifecycleState) -> Result<LifecycleState, CoreError> {
    let allowed = matches!(
        (from, to),
        (LifecycleState::Created, LifecycleState::Admitted)
            | (LifecycleState::Created, LifecycleState::Rejected)
            | (LifecycleState::Admitted, LifecycleState::Running)
            | (LifecycleState::Admitted, LifecycleState::Rejected)
            | (LifecycleState::Running, LifecycleState::WaitingHuman)
            | (LifecycleState::Running, LifecycleState::WaitingWorker)
            | (LifecycleState::Running, LifecycleState::Suspended)
            | (LifecycleState::Running, LifecycleState::Completing)
            | (LifecycleState::Running, LifecycleState::Failing)
            | (LifecycleState::Running, LifecycleState::Revoking)
            | (LifecycleState::Running, LifecycleState::Expired)
            | (LifecycleState::WaitingHuman, LifecycleState::Running)
            | (LifecycleState::WaitingHuman, LifecycleState::Suspended)
            | (LifecycleState::WaitingHuman, LifecycleState::Failing)
            | (LifecycleState::WaitingHuman, LifecycleState::Revoking)
            | (LifecycleState::WaitingWorker, LifecycleState::Running)
            | (LifecycleState::WaitingWorker, LifecycleState::Suspended)
            | (LifecycleState::WaitingWorker, LifecycleState::Failing)
            | (LifecycleState::WaitingWorker, LifecycleState::Revoking)
            | (LifecycleState::Suspended, LifecycleState::Running)
            | (LifecycleState::Suspended, LifecycleState::Failing)
            | (LifecycleState::Suspended, LifecycleState::Revoking)
            | (LifecycleState::Suspended, LifecycleState::Expired)
            | (LifecycleState::Completing, LifecycleState::Completed)
            | (LifecycleState::Completing, LifecycleState::Failing)
            | (LifecycleState::Failing, LifecycleState::Failed)
            | (LifecycleState::Revoking, LifecycleState::Revoked)
    );
    if allowed {
        Ok(to)
    } else {
        Err(CoreError::illegal_transition(from.as_str(), to.as_str()))
    }
}
