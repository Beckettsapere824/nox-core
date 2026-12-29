//! Durable workflow step log (T53).
//!
//! The property that matters: **the same step submitted twice produces one
//! side effect**. A step is keyed by its idempotency key; a replay returns the
//! recorded outcome instead of running the effect again.
//!
//! This is the local half of exactly-once. The external world is at-least-once,
//! so the log records intent before the effect and the outcome after it, and a
//! crash between the two leaves an intent that recovery must reconcile rather
//! than blindly re-run.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Intent recorded, effect not yet confirmed.
    Started,
    Completed,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StepRecord {
    pub step_id: String,
    pub idempotency_key: String,
    pub status: StepStatus,
    /// Digest of the outcome, so a replay can return the same answer.
    pub outcome_digest: Option<String>,
    /// How many times the effect was actually executed. Must stay 1.
    pub effect_count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StepError {
    /// A different step already claimed this idempotency key.
    KeyConflict {
        key: String,
        existing_step: String,
        requested_step: String,
    },
    UnknownStep(String),
    /// The step is not in a state that allows this operation.
    WrongState {
        step: String,
        status: StepStatus,
        wanted: StepStatus,
    },
}

/// The durable step log.
#[derive(Clone, Debug, Default)]
pub struct StepLog {
    steps: HashMap<String, StepRecord>,
    by_key: HashMap<String, String>,
}

/// What `begin` decided.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Begin {
    /// First time: the caller must run the effect, then call `complete`.
    Fresh,
    /// Already completed: return the recorded outcome, do not run the effect.
    AlreadyDone { outcome_digest: String },
    /// Started but not completed: the effect may or may not have run, so the
    /// caller must reconcile rather than retry blindly.
    NeedsReconcile,
}

impl StepLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record intent for a step. This is what makes a replay safe: the second
    /// call sees the first call's record.
    pub fn begin(
        &mut self,
        step_id: &str,
        idempotency_key: &str,
    ) -> Result<Begin, StepError> {
        if let Some(existing_id) = self.by_key.get(idempotency_key) {
            if existing_id != step_id {
                return Err(StepError::KeyConflict {
                    key: idempotency_key.to_string(),
                    existing_step: existing_id.clone(),
                    requested_step: step_id.to_string(),
                });
            }
            let existing = self
                .steps
                .get(existing_id)
                .expect("index points at a step");
            return Ok(match existing.status {
                StepStatus::Completed => Begin::AlreadyDone {
                    outcome_digest: existing
                        .outcome_digest
                        .clone()
                        .unwrap_or_else(|| "sha256:unknown".to_string()),
                },
                StepStatus::Started => Begin::NeedsReconcile,
                StepStatus::Failed => Begin::NeedsReconcile,
            });
        }

        self.steps.insert(
            step_id.to_string(),
            StepRecord {
                step_id: step_id.to_string(),
                idempotency_key: idempotency_key.to_string(),
                status: StepStatus::Started,
                outcome_digest: None,
                effect_count: 0,
            },
        );
        self.by_key
            .insert(idempotency_key.to_string(), step_id.to_string());
        Ok(Begin::Fresh)
    }

    /// Record that the effect ran exactly once and produced this outcome.
    pub fn complete(&mut self, step_id: &str, outcome_digest: &str) -> Result<(), StepError> {
        let step = self
            .steps
            .get_mut(step_id)
            .ok_or_else(|| StepError::UnknownStep(step_id.to_string()))?;
        if step.status == StepStatus::Completed {
            // Completing twice must not double-count the effect.
            return Err(StepError::WrongState {
                step: step_id.to_string(),
                status: step.status,
                wanted: StepStatus::Started,
            });
        }
        step.status = StepStatus::Completed;
        step.outcome_digest = Some(outcome_digest.to_string());
        step.effect_count = 1;
        Ok(())
    }

    pub fn fail(&mut self, step_id: &str) -> Result<(), StepError> {
        let step = self
            .steps
            .get_mut(step_id)
            .ok_or_else(|| StepError::UnknownStep(step_id.to_string()))?;
        if step.status == StepStatus::Completed {
            return Err(StepError::WrongState {
                step: step_id.to_string(),
                status: step.status,
                wanted: StepStatus::Started,
            });
        }
        step.status = StepStatus::Failed;
        Ok(())
    }

    pub fn step(&self, step_id: &str) -> Option<&StepRecord> {
        self.steps.get(step_id)
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Steps that were started but never completed: the ones recovery must
    /// reconcile instead of re-running.
    pub fn unreconciled(&self) -> Vec<&StepRecord> {
        self.steps
            .values()
            .filter(|s| s.status == StepStatus::Started)
            .collect()
    }

    /// Total effects actually executed across all steps.
    pub fn total_effects(&self) -> u32 {
        self.steps.values().map(|s| s.effect_count).sum()
    }
}

/// A step runner that makes the idempotency rule impossible to skip: the only
/// way to run an effect is through `run`, which consults the log first.
pub fn run_step<F>(
    log: &mut StepLog,
    step_id: &str,
    idempotency_key: &str,
    effect: F,
) -> Result<String, StepError>
where
    F: FnOnce() -> String,
{
    match log.begin(step_id, idempotency_key)? {
        Begin::Fresh => {
            let digest = effect();
            log.complete(step_id, &digest)?;
            Ok(digest)
        }
        Begin::AlreadyDone { outcome_digest } => Ok(outcome_digest),
        Begin::NeedsReconcile => {
            // The effect may have run. Do not run it again; report the state so
            // the caller can reconcile with the external system.
            Err(StepError::WrongState {
                step: step_id.to_string(),
                status: StepStatus::Started,
                wanted: StepStatus::Completed,
            })
        }
    }
}
