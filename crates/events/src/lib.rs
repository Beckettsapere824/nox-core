//! Nox event envelope, event catalog, hash chain and checkpoints.
//!
//! Field names are system ABI (design/04 §4.1). The hash chain detects
//! tampering and locates the first broken link; it is not tamper prevention,
//! so checkpoints are meant to be signed and exported elsewhere.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const EVENT_SCHEMA_VERSION: u16 = 1;

/// Genesis link: the previous hash of the first event.
pub const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Event types from design/04 §4.2. Names use `attenuated` and `attached`,
/// not the `.at`→`.nox` substring damage that produced `noxtenuated`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum EventType {
    // identity and authority
    PrincipalCreated,
    CapabilityGranted,
    CapabilityAttenuated,
    CapabilityRevoked,
    PolicyChanged,
    ConsentGranted,
    ConsentRevoked,
    // goals and predictions
    GoalStated,
    PredictionRecorded,
    ClaimAsserted,
    ClaimSuperseded,
    PlanProposed,
    PlanAbandoned,
    // execution
    StepIntent,
    StepStarted,
    ModelCalled,
    ToolCalled,
    HumanRequested,
    HumanDecided,
    StepCompleted,
    StepFailed,
    StepCompensated,
    // results and evidence
    OutcomeObserved,
    EvidenceAttached,
    CheckCompleted,
    ArtifactProduced,
    // correction
    CorrectionRecorded,
    CorrectionAccepted,
    CorrectionRejected,
    EpisodeClosed,
    // memory
    MemoryWritten,
    MemoryRead,
    MemoryShared,
    MemoryExpired,
    MemoryDeleted,
    ContextCompiled,
    // packages and evaluation
    PackageInstalled,
    PackagePromoted,
    PackageRolledBack,
    EvalStarted,
    EvalCompleted,
    EvalGateFailed,
    // data rights
    ExportRequested,
    ExportCompleted,
    DeletionRequested,
    DeletionPropagated,
    DeletionCompleted,
    RetentionChanged,
    // system
    SnapshotCreated,
    ReplayStarted,
    ReplayCompleted,
    SchemaMigrated,
    IndexRebuilt,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrincipalCreated => "principal.created",
            Self::CapabilityGranted => "capability.granted",
            Self::CapabilityAttenuated => "capability.attenuated",
            Self::CapabilityRevoked => "capability.revoked",
            Self::PolicyChanged => "policy.changed",
            Self::ConsentGranted => "consent.granted",
            Self::ConsentRevoked => "consent.revoked",
            Self::GoalStated => "goal.stated",
            Self::PredictionRecorded => "prediction.recorded",
            Self::ClaimAsserted => "claim.asserted",
            Self::ClaimSuperseded => "claim.superseded",
            Self::PlanProposed => "plan.proposed",
            Self::PlanAbandoned => "plan.abandoned",
            Self::StepIntent => "step.intent",
            Self::StepStarted => "step.started",
            Self::ModelCalled => "model.called",
            Self::ToolCalled => "tool.called",
            Self::HumanRequested => "human.requested",
            Self::HumanDecided => "human.decided",
            Self::StepCompleted => "step.completed",
            Self::StepFailed => "step.failed",
            Self::StepCompensated => "step.compensated",
            Self::OutcomeObserved => "outcome.observed",
            Self::EvidenceAttached => "evidence.attached",
            Self::CheckCompleted => "check.completed",
            Self::ArtifactProduced => "artifact.produced",
            Self::CorrectionRecorded => "correction.recorded",
            Self::CorrectionAccepted => "correction.accepted",
            Self::CorrectionRejected => "correction.rejected",
            Self::EpisodeClosed => "episode.closed",
            Self::MemoryWritten => "memory.written",
            Self::MemoryRead => "memory.read",
            Self::MemoryShared => "memory.shared",
            Self::MemoryExpired => "memory.expired",
            Self::MemoryDeleted => "memory.deleted",
            Self::ContextCompiled => "context.compiled",
            Self::PackageInstalled => "package.installed",
            Self::PackagePromoted => "package.promoted",
            Self::PackageRolledBack => "package.rolled_back",
            Self::EvalStarted => "eval.started",
            Self::EvalCompleted => "eval.completed",
            Self::EvalGateFailed => "eval.gate_failed",
            Self::ExportRequested => "export.requested",
            Self::ExportCompleted => "export.completed",
            Self::DeletionRequested => "deletion.requested",
            Self::DeletionPropagated => "deletion.propagated",
            Self::DeletionCompleted => "deletion.completed",
            Self::RetentionChanged => "retention.changed",
            Self::SnapshotCreated => "snapshot.created",
            Self::ReplayStarted => "replay.started",
            Self::ReplayCompleted => "replay.completed",
            Self::SchemaMigrated => "schema.migrated",
            Self::IndexRebuilt => "index.rebuilt",
        }
    }
}

/// Event envelope. Small, scannable, verifiable; payloads live in the object store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub event_id: String,
    pub schema_version: u16,
    pub tenant_id: String,
    pub namespace_id: String,
    pub episode_id: String,
    pub session_id: String,
    pub actor_principal_id: String,
    pub actor_instance_id: String,
    pub event_type: String,
    pub observed_at: String,
    pub recorded_at: String,
    pub sequence: u64,
    pub causation_id: Option<String>,
    pub correlation_id: String,
    pub idempotency_key: Option<String>,
    pub capability_ref: Option<String>,
    pub policy_version: String,
    pub budget_account_id: Option<String>,
    pub payload_object_digest: Option<String>,
    pub provenance: serde_json::Value,
    pub taint: serde_json::Value,
    pub retention_class: String,
    pub prev_event_hash: String,
    pub event_hash: String,
}

impl EventEnvelope {
    /// Hash of everything except `event_hash` and `signature`.
    ///
    /// Canonical form is a fixed key order, so a re-serialised copy of the
    /// same values hashes identically and a changed byte does not.
    pub fn compute_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"nox.event.v1\0");
        for field in [
            self.event_id.as_str(),
            self.schema_version.to_string().as_str(),
            self.tenant_id.as_str(),
            self.namespace_id.as_str(),
            self.episode_id.as_str(),
            self.session_id.as_str(),
            self.actor_principal_id.as_str(),
            self.actor_instance_id.as_str(),
            self.event_type.as_str(),
            self.observed_at.as_str(),
            self.recorded_at.as_str(),
            self.sequence.to_string().as_str(),
            self.causation_id.as_deref().unwrap_or(""),
            self.correlation_id.as_str(),
            self.idempotency_key.as_deref().unwrap_or(""),
            self.capability_ref.as_deref().unwrap_or(""),
            self.policy_version.as_str(),
            self.budget_account_id.as_deref().unwrap_or(""),
            self.payload_object_digest.as_deref().unwrap_or(""),
            &serde_json::to_string(&self.provenance).unwrap_or_default(),
            &serde_json::to_string(&self.taint).unwrap_or_default(),
            self.retention_class.as_str(),
            self.prev_event_hash.as_str(),
        ] {
            hasher.update(field.as_bytes());
            hasher.update([0u8]);
        }
        format!("sha256:{}", hex(&hasher.finalize()))
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Append-only chain with a single writer.
#[derive(Debug, Default)]
pub struct EventChain {
    events: Vec<EventEnvelope>,
}

/// First broken link, as found by verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainBreak {
    /// Index of the first event whose stored hash or link is wrong.
    pub index: usize,
    pub reason: ChainBreakReason,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChainBreakReason {
    HashMismatch {
        stored: String,
        computed: String,
    },
    PrevLinkMismatch {
        stored: String,
        expected: String,
    },
    SequenceGap {
        expected: u64,
        got: u64,
    },
}

impl EventChain {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn events(&self) -> &[EventEnvelope] {
        &self.events
    }

    /// Append an event, filling `sequence`, `prev_event_hash` and `event_hash`.
    pub fn append(&mut self, mut event: EventEnvelope) -> &EventEnvelope {
        let next_sequence = self.events.len() as u64 + 1;
        event.sequence = next_sequence;
        event.prev_event_hash = self
            .events
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        event.event_hash = event.compute_hash();
        self.events.push(event);
        self.events.last().expect("just pushed")
    }

    /// Verify the whole chain and locate the first broken link.
    pub fn verify(&self) -> Result<(), ChainBreak> {
        let mut prev = GENESIS_HASH.to_string();
        for (index, event) in self.events.iter().enumerate() {
            if event.prev_event_hash != prev {
                return Err(ChainBreak {
                    index,
                    reason: ChainBreakReason::PrevLinkMismatch {
                        stored: event.prev_event_hash.clone(),
                        expected: prev,
                    },
                });
            }
            let computed = event.compute_hash();
            if computed != event.event_hash {
                return Err(ChainBreak {
                    index,
                    reason: ChainBreakReason::HashMismatch {
                        stored: event.event_hash.clone(),
                        computed,
                    },
                });
            }
            let expected_sequence = index as u64 + 1;
            if event.sequence != expected_sequence {
                return Err(ChainBreak {
                    index,
                    reason: ChainBreakReason::SequenceGap {
                        expected: expected_sequence,
                        got: event.sequence,
                    },
                });
            }
            prev = event.event_hash.clone();
        }
        Ok(())
    }

    /// Mutable access for tamper probes. Production code must not use it.
    #[doc(hidden)]
    pub fn tamper_for_test(&mut self) -> &mut Vec<EventEnvelope> {
        &mut self.events
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            sequence: self.events.len() as u64,
            hash: self
                .events
                .last()
                .map(|e| e.event_hash.clone())
                .unwrap_or_else(|| GENESIS_HASH.to_string()),
            object_count: self.events.len() as u64,
            schema_version: EVENT_SCHEMA_VERSION,
            signature: None,
        }
    }

    /// Verify from a checkpoint forward, not from genesis.
    pub fn verify_from(&self, checkpoint: &Checkpoint) -> Result<(), ChainBreak> {
        let start = checkpoint.sequence as usize;
        if start > self.events.len() {
            return Err(ChainBreak {
                index: self.events.len(),
                reason: ChainBreakReason::SequenceGap {
                    expected: checkpoint.sequence,
                    got: self.events.len() as u64,
                },
            });
        }
        if start > 0 {
            let anchor = &self.events[start - 1];
            if anchor.event_hash != checkpoint.hash {
                return Err(ChainBreak {
                    index: start - 1,
                    reason: ChainBreakReason::HashMismatch {
                        stored: checkpoint.hash.clone(),
                        computed: anchor.event_hash.clone(),
                    },
                });
            }
        }
        let mut prev = checkpoint.hash.clone();
        for (offset, event) in self.events[start..].iter().enumerate() {
            let index = start + offset;
            if event.prev_event_hash != prev {
                return Err(ChainBreak {
                    index,
                    reason: ChainBreakReason::PrevLinkMismatch {
                        stored: event.prev_event_hash.clone(),
                        expected: prev,
                    },
                });
            }
            let computed = event.compute_hash();
            if computed != event.event_hash {
                return Err(ChainBreak {
                    index,
                    reason: ChainBreakReason::HashMismatch {
                        stored: event.event_hash.clone(),
                        computed,
                    },
                });
            }
            prev = event.event_hash.clone();
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub sequence: u64,
    pub hash: String,
    pub object_count: u64,
    pub schema_version: u16,
    pub signature: Option<String>,
}

/// Convenience builder for tests and service code.
pub struct EventBuilder {
    envelope: EventEnvelope,
}

impl EventBuilder {
    pub fn new(event_id: impl Into<String>, event_type: EventType) -> Self {
        Self {
            envelope: EventEnvelope {
                event_id: event_id.into(),
                schema_version: EVENT_SCHEMA_VERSION,
                tenant_id: "tenant-local".to_string(),
                namespace_id: "ns-default".to_string(),
                episode_id: "ep-1".to_string(),
                session_id: "sess-1".to_string(),
                actor_principal_id: "p-thinking".to_string(),
                actor_instance_id: "inst-1".to_string(),
                event_type: event_type.as_str().to_string(),
                observed_at: "2026-12-26T19:00:00Z".to_string(),
                recorded_at: "2026-12-26T19:00:01Z".to_string(),
                sequence: 0,
                causation_id: None,
                correlation_id: "ep-1".to_string(),
                idempotency_key: None,
                capability_ref: None,
                policy_version: "policy-1".to_string(),
                budget_account_id: None,
                payload_object_digest: None,
                provenance: serde_json::json!({"source": "test"}),
                taint: serde_json::json!({}),
                retention_class: "standard".to_string(),
                prev_event_hash: GENESIS_HASH.to_string(),
                event_hash: String::new(),
            },
        }
    }

    pub fn payload_digest(mut self, digest: impl Into<String>) -> Self {
        self.envelope.payload_object_digest = Some(digest.into());
        self
    }

    pub fn build(self) -> EventEnvelope {
        self.envelope
    }
}

#[cfg(test)]
mod tests;
