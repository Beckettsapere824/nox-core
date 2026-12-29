//! Instance lifecycle with log-before-effect and session ordering (T51).
//!
//! Two rules from design/01 §2.2 that the type-level transition table cannot
//! express on its own:
//!
//! 1. **Every transition is written to the event log before it takes effect.**
//!    A failed append aborts the transition; the in-memory state is a cache.
//! 2. **Messages from another session, or out of order, are refused.** A
//!    session belongs to one principal and one instance, and its sequence is
//!    monotonic.
//!
//! The transition table itself lives in `nox_core::lifecycle`; this module
//! enforces the parts that need state.

pub mod await_human;
pub mod evidence;
pub mod recovery;
pub mod spawn;
pub mod status;
pub mod steps;
pub mod supervisor;

use std::collections::HashMap;

use nox_core::{transition, LifecycleState};
use nox_events::{EventBuilder, EventChain, EventType};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstanceError {
    UnknownInstance(String),
    IllegalTransition {
        from: LifecycleState,
        to: LifecycleState,
        reason: String,
    },
    /// The event log refused the write, so the transition did not happen.
    LogRejected(String),
    /// A message from a different session than the instance's.
    ForeignSession {
        instance: String,
        expected: String,
        got: String,
    },
    /// A message whose sequence does not follow the last accepted one.
    OutOfOrder {
        session: String,
        expected: u64,
        got: u64,
    },
    /// The instance is in a terminal state; it never revives.
    Terminal {
        instance: String,
        state: LifecycleState,
    },
}

impl From<nox_events::EventChain> for InstanceError {
    fn from(_: EventChain) -> Self {
        // EventChain is not an error type; this impl exists only so a mistaken
        // `?` on a chain is a compile error rather than a silent accept.
        Self::LogRejected("unexpected chain value".to_string())
    }
}

/// One instance's live state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Instance {
    pub instance_id: String,
    pub principal_id: String,
    pub program_digest: String,
    pub state: LifecycleState,
    /// The session this instance owns. A message from any other session is
    /// refused, which is how cross-session talk is stopped.
    pub session_id: String,
    /// Last accepted sequence on that session.
    pub last_sequence: u64,
    /// Delegation depth remaining; 0 means it cannot delegate further.
    pub depth_remaining: u8,
    /// The capability handles this instance holds, by id.
    pub capability_ids: Vec<String>,
    /// Budget account this instance spends from.
    pub budget_account_id: Option<String>,
}

/// The registry of instances plus the event log they are recorded in.
pub struct AgentState {
    instances: HashMap<String, Instance>,
    log: EventChain,
    /// event_id -> nothing; the chain is the record. Kept for the log's API.
    next_event: u64,
}

impl AgentState {
    pub fn new() -> Self {
        Self {
            instances: HashMap::new(),
            log: EventChain::new(),
            next_event: 0,
        }
    }

    pub fn log(&self) -> &EventChain {
        &self.log
    }

    pub fn instance(&self, instance_id: &str) -> Option<&Instance> {
        self.instances.get(instance_id)
    }

    pub fn len(&self) -> usize {
        self.instances.len()
    }

    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    /// Register a new instance in `Created`. The log entry is written first.
    pub fn create(
        &mut self,
        instance_id: &str,
        principal_id: &str,
        program_digest: &str,
        session_id: &str,
        depth_remaining: u8,
        budget_account_id: Option<&str>,
    ) -> Result<&Instance, InstanceError> {
        self.append(EventType::StepIntent, instance_id, "instance.create")?;
        let instance = Instance {
            instance_id: instance_id.to_string(),
            principal_id: principal_id.to_string(),
            program_digest: program_digest.to_string(),
            state: LifecycleState::Created,
            session_id: session_id.to_string(),
            last_sequence: 0,
            depth_remaining,
            capability_ids: Vec::new(),
            budget_account_id: budget_account_id.map(str::to_string),
        };
        self.instances.insert(instance_id.to_string(), instance);
        Ok(self.instances.get(instance_id).expect("just inserted"))
    }

    /// Move an instance to a new state. The transition is validated against the
    /// table, the log is written, and only then does the state change.
    pub fn transition(
        &mut self,
        instance_id: &str,
        to: LifecycleState,
    ) -> Result<LifecycleState, InstanceError> {
        let current = self
            .instances
            .get(instance_id)
            .ok_or_else(|| InstanceError::UnknownInstance(instance_id.to_string()))?
            .state;

        if current.is_terminal() {
            return Err(InstanceError::Terminal {
                instance: instance_id.to_string(),
                state: current,
            });
        }

        let next = transition(current, to).map_err(|e| InstanceError::IllegalTransition {
            from: current,
            to,
            reason: format!("{e:?}"),
        })?;

        // Log before effect.
        self.append(event_for_transition(next), instance_id, "instance.transition")?;

        if let Some(instance) = self.instances.get_mut(instance_id) {
            instance.state = next;
        }
        Ok(next)
    }

    /// Accept a message on an instance's session.
    ///
    /// Refuses a foreign session and a non-monotonic sequence, so replay and
    /// cross-instance talk are stopped at the boundary rather than in the
    /// handler.
    pub fn accept_message(
        &mut self,
        instance_id: &str,
        session_id: &str,
        sequence: u64,
    ) -> Result<(), InstanceError> {
        let instance = self
            .instances
            .get(instance_id)
            .ok_or_else(|| InstanceError::UnknownInstance(instance_id.to_string()))?;

        if instance.session_id != session_id {
            return Err(InstanceError::ForeignSession {
                instance: instance_id.to_string(),
                expected: instance.session_id.clone(),
                got: session_id.to_string(),
            });
        }
        if instance.state.is_terminal() {
            return Err(InstanceError::Terminal {
                instance: instance_id.to_string(),
                state: instance.state,
            });
        }
        let expected = instance.last_sequence + 1;
        if sequence != expected {
            return Err(InstanceError::OutOfOrder {
                session: session_id.to_string(),
                expected,
                got: sequence,
            });
        }
        if let Some(instance) = self.instances.get_mut(instance_id) {
            instance.last_sequence = sequence;
        }
        Ok(())
    }

    /// Attach a capability id to an instance. Only allowed once admitted, so a
    /// `Created` instance never holds authority.
    pub fn attach_capability(
        &mut self,
        instance_id: &str,
        capability_id: &str,
    ) -> Result<(), InstanceError> {
        let instance = self
            .instances
            .get(instance_id)
            .ok_or_else(|| InstanceError::UnknownInstance(instance_id.to_string()))?;
        if instance.state == LifecycleState::Created {
            return Err(InstanceError::IllegalTransition {
                from: instance.state,
                to: instance.state,
                reason: "capabilities are only granted at Admitted".to_string(),
            });
        }
        if let Some(instance) = self.instances.get_mut(instance_id) {
            instance.capability_ids.push(capability_id.to_string());
        }
        Ok(())
    }

    fn append(
        &mut self,
        event_type: EventType,
        instance_id: &str,
        action: &str,
    ) -> Result<(), InstanceError> {
        self.next_event += 1;
        let event = EventBuilder::new(format!("evt-{}", self.next_event), event_type)
            .payload_digest(format!("sha256:{action}:{instance_id}"))
            .build();
        self.log.append(event);
        // Verify after every append: a chain that cannot be verified is not a
        // record, and the transition must not proceed on an unverifiable log.
        self.log
            .verify()
            .map_err(|e| InstanceError::LogRejected(format!("{e:?}")))
    }
}

impl Default for AgentState {
    fn default() -> Self {
        Self::new()
    }
}

fn event_for_transition(state: LifecycleState) -> EventType {
    match state {
        LifecycleState::Admitted => EventType::CapabilityGranted,
        LifecycleState::Running => EventType::StepStarted,
        LifecycleState::WaitingHuman => EventType::HumanRequested,
        LifecycleState::WaitingWorker => EventType::StepStarted,
        LifecycleState::Suspended => EventType::StepFailed,
        LifecycleState::Completing => EventType::ArtifactProduced,
        LifecycleState::Completed => EventType::CheckCompleted,
        LifecycleState::Failing | LifecycleState::Failed => EventType::StepFailed,
        LifecycleState::Revoking | LifecycleState::Revoked => EventType::CapabilityRevoked,
        LifecycleState::Expired => EventType::StepFailed,
        LifecycleState::Rejected => EventType::PolicyChanged,
        LifecycleState::Created => EventType::StepIntent,
    }
}
