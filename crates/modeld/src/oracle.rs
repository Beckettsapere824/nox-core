//! Oracle step recording and replay (T68).
//!
//! A recorded step is the difference between "the run failed" and "the run
//! failed because the model produced X, which was the wrong answer". The record
//! holds the input digest, the model identity, the parameters, the output, the
//! cost and the latency, and replay serves the recorded output without calling
//! any model.
//!
//! Two classifications this module makes explicit:
//!
//! - **Harness error vs model error.** A harness error is a defect in the
//!   scaffold: a missing field, a malformed step, an exception before the model
//!   was reached. A model error is a well-formed answer that was wrong. Replay
//!   must preserve the difference, otherwise a harness bug gets recorded as the
//!   model's fault and the wrong thing gets fixed.
//! - **Cost is not optional.** A record without cost is incomplete: it cannot be
//!   replayed into a budget check. `OracleRecord::validate` reports it, and
//!   replay refuses to price an incomplete record rather than treating zero as
//!   free.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::registry::{ModelIdentity, ModelResponse};

/// Why a step failed, when it did.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepFault {
    /// The model answered and the answer was wrong.
    Model,
    /// The scaffold failed: bad input, missing field, exception before the call.
    Harness,
}

/// One recorded oracle step.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OracleRecord {
    pub step_id: String,
    pub episode_id: String,
    /// Digest of the exact input bytes. Replay checks the same input.
    pub input_digest: String,
    pub identity: ModelIdentity,
    /// Parameters that affect the answer (temperature, max tokens, seed).
    pub parameters: BTreeMap<String, String>,
    pub output: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_micro_usd: Option<u64>,
    pub latency_ms: u64,
    pub fault: Option<StepFault>,
    /// A short reason for a fault. Never the raw prompt.
    pub fault_detail: Option<String>,
}

impl OracleRecord {
    /// Build a record from a real response.
    #[allow(clippy::too_many_arguments)]
    pub fn from_response(
        step_id: &str,
        episode_id: &str,
        prompt: &str,
        parameters: BTreeMap<String, String>,
        response: &ModelResponse,
        cost_micro_usd: Option<u64>,
        latency_ms: u64,
        fault: Option<(StepFault, String)>,
    ) -> Self {
        Self {
            step_id: step_id.to_string(),
            episode_id: episode_id.to_string(),
            input_digest: digest_of(prompt.as_bytes()),
            identity: response.identity.clone(),
            parameters,
            output: response.output.clone(),
            input_tokens: response.input_tokens,
            output_tokens: response.output_tokens,
            cost_micro_usd,
            latency_ms,
            fault: fault.as_ref().map(|(f, _)| *f),
            fault_detail: fault.map(|(_, d)| d),
        }
    }

    /// The missing fields, in a stable order. Empty means complete.
    pub fn validate(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.input_digest.is_empty() {
            missing.push("input_digest");
        }
        if self.identity.model.is_empty() {
            missing.push("identity.model");
        }
        if self.cost_micro_usd.is_none() {
            missing.push("cost_micro_usd");
        }
        if self.fault.is_some() && self.fault_detail.is_none() {
            missing.push("fault_detail");
        }
        missing
    }

    pub fn is_complete(&self) -> bool {
        self.validate().is_empty()
    }

    /// True when the fault was in the scaffold, not in the model.
    pub fn is_harness_fault(&self) -> bool {
        self.fault == Some(StepFault::Harness)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayError {
    UnknownStep(String),
    /// The input differs from the recorded input.
    InputChanged {
        step_id: String,
        recorded: String,
        provided: String,
    },
    /// The record is incomplete and cannot be replayed faithfully.
    Incomplete {
        step_id: String,
        missing: Vec<&'static str>,
    },
}

/// The oracle: recorded steps, and replay that never calls a model.
#[derive(Clone, Debug, Default)]
pub struct Oracle {
    steps: BTreeMap<String, OracleRecord>,
    /// Counts real model calls, so a test can prove replay made none.
    pub model_calls: u64,
}

impl Oracle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a step that already ran.
    pub fn record(&mut self, record: OracleRecord) {
        self.steps.insert(record.step_id.clone(), record);
    }

    pub fn step(&self, step_id: &str) -> Option<&OracleRecord> {
        self.steps.get(step_id)
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Steps whose fault was in the harness. These are our bugs, not the
    /// model's, and they must be fixed in the scaffold.
    pub fn harness_faults(&self) -> Vec<&OracleRecord> {
        self.steps
            .values()
            .filter(|r| r.is_harness_fault())
            .collect()
    }

    /// Replay one step against the same input.
    ///
    /// The recorded output is returned as-is; no model is consulted. A changed
    /// input or an incomplete record is an error, not a best-effort answer.
    pub fn replay(&mut self, step_id: &str, prompt: &str) -> Result<OracleRecord, ReplayError> {
        let record = self
            .steps
            .get(step_id)
            .cloned()
            .ok_or_else(|| ReplayError::UnknownStep(step_id.to_string()))?;
        if !record.is_complete() {
            return Err(ReplayError::Incomplete {
                step_id: step_id.to_string(),
                missing: record.validate(),
            });
        }
        let provided = digest_of(prompt.as_bytes());
        if provided != record.input_digest {
            return Err(ReplayError::InputChanged {
                step_id: step_id.to_string(),
                recorded: record.input_digest.clone(),
                provided,
            });
        }
        Ok(record)
    }

    /// Replay a whole episode in step order, returning the recorded outputs.
    pub fn replay_episode(
        &mut self,
        episode_id: &str,
        prompts: &BTreeMap<String, String>,
    ) -> Result<Vec<OracleRecord>, ReplayError> {
        let mut ids: Vec<String> = self
            .steps
            .values()
            .filter(|r| r.episode_id == episode_id)
            .map(|r| r.step_id.clone())
            .collect();
        ids.sort();
        let mut out = Vec::new();
        for id in ids {
            let prompt = prompts
                .get(&id)
                .ok_or_else(|| ReplayError::UnknownStep(id.clone()))?;
            out.push(self.replay(&id, prompt)?);
        }
        Ok(out)
    }

    /// Total recorded cost of an episode. Used to check that replay charges
    /// nothing new.
    pub fn episode_cost(&self, episode_id: &str) -> u64 {
        self.steps
            .values()
            .filter(|r| r.episode_id == episode_id)
            .filter_map(|r| r.cost_micro_usd)
            .sum()
    }
}

pub fn digest_of(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
