//! The evidence gate for completion (T55, I8).
//!
//! **Self-report does not change state.** An instance reaches `Completed` only
//! when an independent check has passed on a real artifact. The check runs in
//! this module, not in the worker, and the worker's own claim is an input that
//! is never trusted on its own.
//!
//! Rejected, each for a specific reason:
//! - an empty artifact,
//! - evidence whose digest does not match the artifact,
//! - evidence produced by the same instance that produced the artifact
//!   (self-check),
//! - expired evidence,
//! - evidence from another task.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// What a check is allowed to be.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    /// A deterministic check: a test suite, a digest comparison, a schema
    /// validation. The only kind that can complete a task without a human.
    Deterministic,
    /// A judge model. Recorded, but never sufficient alone.
    Judge,
    /// A human decision.
    Human,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Artifact {
    pub artifact_id: String,
    pub digest: String,
    /// The instance that produced it.
    pub producer_instance: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub evidence_id: String,
    /// The artifact this evidence is about.
    pub artifact_digest: String,
    pub check_kind: CheckKind,
    /// The instance that ran the check. Must differ from the artifact's
    /// producer.
    pub checker_instance: String,
    pub passed: bool,
    /// When the check finished, in seconds. Compared against `expires_at`.
    pub checked_at: u64,
    pub expires_at: u64,
    /// The task this evidence belongs to.
    pub task_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceError {
    EmptyArtifact,
    /// The evidence is not about this artifact.
    ArtifactMismatch {
        expected: String,
        got: String,
    },
    /// The instance checked its own work.
    SelfCheck {
        instance: String,
    },
    /// The check did not pass.
    CheckFailed,
    /// The evidence is past its expiry.
    Expired {
        checked_at: u64,
        expires_at: u64,
        now: u64,
    },
    /// The evidence belongs to a different task.
    WrongTask {
        expected: String,
        got: String,
    },
    /// A judge alone cannot complete a task.
    JudgeAlone,
    UnknownEvidence(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    /// The evidence gate passed; the instance may move to Completed.
    Completed,
    /// The gate refused; the instance must go to Failing with this reason.
    Rejected,
}

/// The result of running the gate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GateResult {
    pub outcome: Completion,
    pub reason: Option<String>,
}

/// The evidence store plus the gate.
#[derive(Clone, Debug, Default)]
pub struct EvidenceGate {
    evidence: HashMap<String, Evidence>,
}

impl EvidenceGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn submit(&mut self, evidence: Evidence) {
        self.evidence
            .insert(evidence.evidence_id.clone(), evidence);
    }

    pub fn evidence(&self, id: &str) -> Option<&Evidence> {
        self.evidence.get(id)
    }

    pub fn len(&self) -> usize {
        self.evidence.len()
    }

    pub fn is_empty(&self) -> bool {
        self.evidence.is_empty()
    }

    /// Decide whether a task may be completed.
    ///
    /// `claimed_complete` is the worker's self-report. It is accepted as an
    /// input and deliberately never consulted: the decision comes from the
    /// artifact and the independent check alone.
    pub fn decide(
        &self,
        task_id: &str,
        artifact: &Artifact,
        evidence_id: &str,
        now: u64,
        claimed_complete: bool,
    ) -> GateResult {
        let _ = claimed_complete;
        match self.check(task_id, artifact, evidence_id, now) {
            Ok(()) => GateResult {
                outcome: Completion::Completed,
                reason: None,
            },
            Err(e) => GateResult {
                outcome: Completion::Rejected,
                reason: Some(format!("{e:?}")),
            },
        }
    }

    /// The gate's real rule, exposed for callers that want the typed error.
    pub fn check(
        &self,
        task_id: &str,
        artifact: &Artifact,
        evidence_id: &str,
        now: u64,
    ) -> Result<(), EvidenceError> {
        if artifact.bytes == 0 || artifact.digest.is_empty() {
            return Err(EvidenceError::EmptyArtifact);
        }

        let evidence = self
            .evidence
            .get(evidence_id)
            .ok_or_else(|| EvidenceError::UnknownEvidence(evidence_id.to_string()))?;

        if evidence.artifact_digest != artifact.digest {
            return Err(EvidenceError::ArtifactMismatch {
                expected: artifact.digest.clone(),
                got: evidence.artifact_digest.clone(),
            });
        }
        if evidence.task_id != task_id {
            return Err(EvidenceError::WrongTask {
                expected: task_id.to_string(),
                got: evidence.task_id.clone(),
            });
        }
        if evidence.checker_instance == artifact.producer_instance {
            return Err(EvidenceError::SelfCheck {
                instance: artifact.producer_instance.clone(),
            });
        }
        if !evidence.passed {
            return Err(EvidenceError::CheckFailed);
        }
        if now >= evidence.expires_at {
            return Err(EvidenceError::Expired {
                checked_at: evidence.checked_at,
                expires_at: evidence.expires_at,
                now,
            });
        }
        if evidence.check_kind == CheckKind::Judge {
            return Err(EvidenceError::JudgeAlone);
        }
        Ok(())
    }

    /// Evidence whose check ran on the same instance as the artifact. Reported
    /// so a caller can see how many "passes" were self-reported.
    pub fn self_checks(&self) -> Vec<&Evidence> {
        self.evidence
            .values()
            .filter(|e| e.checker_instance == e.artifact_digest)
            .collect()
    }
}

/// Build a well-formed evidence record for a check that ran elsewhere.
pub fn independent_evidence(
    evidence_id: &str,
    artifact: &Artifact,
    checker_instance: &str,
    task_id: &str,
    now: u64,
    ttl_seconds: u64,
) -> Evidence {
    Evidence {
        evidence_id: evidence_id.to_string(),
        artifact_digest: artifact.digest.clone(),
        check_kind: CheckKind::Deterministic,
        checker_instance: checker_instance.to_string(),
        passed: true,
        checked_at: now,
        expires_at: now + ttl_seconds,
        task_id: task_id.to_string(),
    }
}
