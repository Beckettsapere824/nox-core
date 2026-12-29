//! Episode, prediction, outcome and correction (T63).
//!
//! A correction is not feedback. It is a system event that must name what was
//! predicted, what the world did, and what changes as a result. Four rules:
//!
//! 1. **No prediction, no correction.** A correction targets a recorded
//!    prediction. An after-the-fact explanation cannot be backfilled as the
//!    original judgment.
//! 2. **No evidence, no correction.** Every correction cites at least one
//!    observed outcome that exists in the object store, and that outcome belongs
//!    to the same episode.
//! 3. **Self-introspection is weak.** A correction authored by the instance that
//!    made the mistake can be `Weak` at most and cannot change policy, package or
//!    model routing. Only a world receipt, an independent check, or a human can.
//! 4. **A correction that changes nothing is recorded as such.** `AppliesTo::None`
//!    is explicit ("observe only") rather than an empty effect that looks like a
//!    closure.
//!
//! The chain is the point: round one records a prediction and an outcome; round
//! two compiles context that carries the correction, so the change is measurable
//! rather than asserted.

use serde::{Deserialize, Serialize};

use crate::log::{EventLog, LogError};
use crate::store::{ObjectKind, ObjectStore};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Fact,
    Model,
    Plan,
    Tool,
    Policy,
    Budget,
    Preference,
    Timing,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    Weak,
    Moderate,
    Strong,
    Decisive,
}

/// Where the correction came from, strongest last. The ordering is used by the
/// rule that only a non-self source may change policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrectionSource {
    /// The same instance reflecting on its own failure. Weakest.
    SelfIntrospection,
    Human,
    IndependentCheck,
    /// A receipt from the world: a test result, a payment result, a file state.
    WorldReceipt,
}

impl CorrectionSource {
    /// Only these may change policy, package or routing.
    pub fn may_change_system(self) -> bool {
        !matches!(self, Self::SelfIntrospection)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppliesTo {
    /// Recorded but deliberately changes nothing yet.
    None,
    Claim,
    ContextRule,
    Policy,
    Package,
    ModelRouting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrainingUse {
    Forbidden,
    Allowed,
    RequiresConsent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    Reversible,
    Compensable,
    Irreversible,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Prediction {
    pub prediction_id: String,
    pub episode_id: String,
    pub goal_ref: String,
    pub claim_refs: Vec<String>,
    pub expected_outcome: String,
    pub success_criteria: Vec<String>,
    pub failure_criteria: Vec<String>,
    /// Basis points, 0..=10_000, so the value serialises without floats.
    pub confidence_bp: u16,
    pub horizon: String,
    pub reversibility: Reversibility,
    pub author_principal_id: String,
    pub model_binding: String,
    pub recorded_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    pub outcome_id: String,
    pub episode_id: String,
    /// The prediction this outcome is evidence about, when known.
    pub prediction_id: Option<String>,
    pub observed_digest: String,
    pub observed_at: u64,
    pub recorded_at: u64,
    /// Independent checks and world receipts share a group only if they share a
    /// source; duplicates from one model are not independent evidence.
    pub independence_group: String,
    pub check_method: String,
}

/// The concrete change a correction makes to the next context assembly.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContextEffect {
    /// Claims that must not appear in the next bundle.
    pub exclude_claims: Vec<String>,
    /// Text the next bundle must carry as a delegated instruction.
    pub instruction: Option<String>,
    /// Claims that should rank higher next time.
    pub prefer_claims: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Correction {
    pub correction_id: String,
    pub episode_id: String,
    pub target_prediction_id: String,
    pub target_claim_refs: Vec<String>,
    pub observed_outcome_refs: Vec<String>,
    pub error_kind: ErrorKind,
    pub statement: String,
    pub source: CorrectionSource,
    pub source_principal_id: String,
    pub independence_group: String,
    pub strength: Strength,
    pub applies_to: AppliesTo,
    pub effect: ContextEffect,
    pub expires_at: Option<u64>,
    pub training_use: TrainingUse,
    pub recorded_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EpisodeError {
    UnknownEpisode(String),
    UnknownPrediction(String),
    /// A correction must cite at least one observed outcome.
    NoEvidence { correction_id: String },
    /// The cited outcome does not exist in the store.
    UnknownOutcome { outcome_id: String },
    /// The cited outcome belongs to a different episode.
    ForeignOutcome {
        outcome_id: String,
        episode: String,
    },
    /// Self-introspection may only be weak.
    SelfIntrospectionTooStrong { strength: Strength },
    /// Self-introspection cannot change policy, package or routing.
    SelfCannotChangeSystem { applies_to: AppliesTo },
    /// A claim correction must name the claim.
    ClaimCorrectionWithoutTarget { correction_id: String },
    EpisodeClosed(String),
    Store(String),
    Log(String),
}

impl From<crate::store::StoreError> for EpisodeError {
    fn from(e: crate::store::StoreError) -> Self {
        Self::Store(format!("{e:?}"))
    }
}

impl From<LogError> for EpisodeError {
    fn from(e: LogError) -> Self {
        Self::Log(format!("{e:?}"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpisodeState {
    Open,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Episode {
    pub episode_id: String,
    pub goal_ref: String,
    pub principal_id: String,
    pub state: EpisodeState,
    pub opened_at: u64,
    pub closed_at: Option<u64>,
}

/// The episode ledger. Everything written here is also appended to the event
/// log, so the chain is auditable even if the ledger is dropped.
pub struct EpisodeLedger {
    episodes: Vec<Episode>,
    predictions: Vec<Prediction>,
    outcomes: Vec<Outcome>,
    corrections: Vec<Correction>,
}

impl Default for EpisodeLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl EpisodeLedger {
    pub fn new() -> Self {
        Self {
            episodes: Vec::new(),
            predictions: Vec::new(),
            outcomes: Vec::new(),
            corrections: Vec::new(),
        }
    }

    pub fn episode(&self, id: &str) -> Option<&Episode> {
        self.episodes.iter().find(|e| e.episode_id == id)
    }

    pub fn predictions(&self) -> &[Prediction] {
        &self.predictions
    }

    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }

    pub fn corrections(&self) -> &[Correction] {
        &self.corrections
    }

    pub fn corrections_for(&self, prediction_id: &str) -> Vec<&Correction> {
        self.corrections
            .iter()
            .filter(|c| c.target_prediction_id == prediction_id)
            .collect()
    }

    pub fn open(
        &mut self,
        episode_id: &str,
        goal_ref: &str,
        principal_id: &str,
        now: u64,
    ) -> Result<&Episode, EpisodeError> {
        self.episodes.push(Episode {
            episode_id: episode_id.to_string(),
            goal_ref: goal_ref.to_string(),
            principal_id: principal_id.to_string(),
            state: EpisodeState::Open,
            opened_at: now,
            closed_at: None,
        });
        Ok(self.episodes.last().expect("just pushed"))
    }

    /// Record a prediction before the action. Required before a correction can
    /// be serious, so an after-the-fact explanation cannot be backfilled.
    pub fn predict(
        &mut self,
        prediction: Prediction,
        log: &mut EventLog,
        now: u64,
    ) -> Result<(), EpisodeError> {
        let episode = self
            .episodes
            .iter()
            .find(|e| e.episode_id == prediction.episode_id)
            .ok_or_else(|| EpisodeError::UnknownEpisode(prediction.episode_id.clone()))?;
        if episode.state == EpisodeState::Closed {
            return Err(EpisodeError::EpisodeClosed(prediction.episode_id.clone()));
        }
        if prediction.confidence_bp > 10_000 {
            return Err(EpisodeError::Store(
                "confidence_bp must be 0..=10000".to_string(),
            ));
        }
        let mut event = crate::log::simple_event(
            &prediction.prediction_id,
            nox_events::EventType::PredictionRecorded,
        );
        event.episode_id = prediction.episode_id.clone();
        event.correlation_id = prediction.episode_id.clone();
        event.actor_principal_id = prediction.author_principal_id.clone();
        log.append(event, now)?;
        self.predictions.push(prediction);
        Ok(())
    }

    /// Record what the world did, not what the agent hoped.
    pub fn observe(
        &mut self,
        outcome: Outcome,
        store: &ObjectStore,
        log: &mut EventLog,
        now: u64,
    ) -> Result<(), EpisodeError> {
        let episode = self
            .episodes
            .iter()
            .find(|e| e.episode_id == outcome.episode_id)
            .ok_or_else(|| EpisodeError::UnknownEpisode(outcome.episode_id.clone()))?;
        if episode.state == EpisodeState::Closed {
            return Err(EpisodeError::EpisodeClosed(outcome.episode_id.clone()));
        }
        // An outcome must point at a real observed object: a receipt, a test
        // result, a file digest. A bare string is not evidence.
        if store.header(&outcome.observed_digest).is_none() {
            return Err(EpisodeError::UnknownOutcome {
                outcome_id: outcome.observed_digest.clone(),
            });
        }
        let mut event =
            crate::log::simple_event(&outcome.outcome_id, nox_events::EventType::OutcomeObserved);
        event.episode_id = outcome.episode_id.clone();
        event.correlation_id = outcome.episode_id.clone();
        event.payload_object_digest = Some(outcome.observed_digest.clone());
        log.append(event, now)?;
        self.outcomes.push(outcome);
        Ok(())
    }

    /// Record a correction. This is the gate: no evidence, no correction.
    pub fn correct(
        &mut self,
        correction: Correction,
        store: &ObjectStore,
        log: &mut EventLog,
        now: u64,
    ) -> Result<(), EpisodeError> {
        let episode = self
            .episodes
            .iter()
            .find(|e| e.episode_id == correction.episode_id)
            .ok_or_else(|| EpisodeError::UnknownEpisode(correction.episode_id.clone()))?;
        if episode.state == EpisodeState::Closed {
            return Err(EpisodeError::EpisodeClosed(correction.episode_id.clone()));
        }

        let prediction = self
            .predictions
            .iter()
            .find(|p| p.prediction_id == correction.target_prediction_id)
            .ok_or_else(|| {
                EpisodeError::UnknownPrediction(correction.target_prediction_id.clone())
            })?;
        if prediction.episode_id != correction.episode_id {
            return Err(EpisodeError::UnknownPrediction(
                correction.target_prediction_id.clone(),
            ));
        }

        // Rule 2: evidence is mandatory.
        if correction.observed_outcome_refs.is_empty() {
            return Err(EpisodeError::NoEvidence {
                correction_id: correction.correction_id.clone(),
            });
        }
        for outcome_id in &correction.observed_outcome_refs {
            let outcome = self
                .outcomes
                .iter()
                .find(|o| &o.outcome_id == outcome_id)
                .ok_or_else(|| EpisodeError::UnknownOutcome {
                    outcome_id: outcome_id.clone(),
                })?;
            if outcome.episode_id != correction.episode_id {
                return Err(EpisodeError::ForeignOutcome {
                    outcome_id: outcome_id.clone(),
                    episode: outcome.episode_id.clone(),
                });
            }
            if store.header(&outcome.observed_digest).is_none() {
                return Err(EpisodeError::UnknownOutcome {
                    outcome_id: outcome_id.clone(),
                });
            }
        }

        // Rule 3: self-introspection is weak and cannot change the system.
        if correction.source == CorrectionSource::SelfIntrospection {
            if correction.strength > Strength::Weak {
                return Err(EpisodeError::SelfIntrospectionTooStrong {
                    strength: correction.strength,
                });
            }
            if !matches!(
                correction.applies_to,
                AppliesTo::None | AppliesTo::Claim | AppliesTo::ContextRule
            ) {
                return Err(EpisodeError::SelfCannotChangeSystem {
                    applies_to: correction.applies_to,
                });
            }
        }

        // Rule 4: a claim correction must name its claim.
        if correction.applies_to == AppliesTo::Claim && correction.target_claim_refs.is_empty() {
            return Err(EpisodeError::ClaimCorrectionWithoutTarget {
                correction_id: correction.correction_id.clone(),
            });
        }

        let mut event = crate::log::simple_event(
            &correction.correction_id,
            nox_events::EventType::CorrectionAccepted,
        );
        event.episode_id = correction.episode_id.clone();
        event.correlation_id = correction.episode_id.clone();
        event.actor_principal_id = correction.source_principal_id.clone();
        event.taint = serde_json::json!({
            "source": correction.source,
            "strength": correction.strength,
            "applies_to": correction.applies_to,
        });
        log.append(event, now)?;
        self.corrections.push(correction);
        Ok(())
    }

    /// Close an episode. Corrections after closing are refused: a closed chain
    /// is history, not a draft.
    pub fn close(
        &mut self,
        episode_id: &str,
        log: &mut EventLog,
        now: u64,
    ) -> Result<(), EpisodeError> {
        let episode = self
            .episodes
            .iter_mut()
            .find(|e| e.episode_id == episode_id)
            .ok_or_else(|| EpisodeError::UnknownEpisode(episode_id.to_string()))?;
        if episode.state == EpisodeState::Closed {
            return Err(EpisodeError::EpisodeClosed(episode_id.to_string()));
        }
        episode.state = EpisodeState::Closed;
        episode.closed_at = Some(now);
        let mut event = crate::log::simple_event(
            &format!("evt-close-{episode_id}"),
            nox_events::EventType::EpisodeClosed,
        );
        event.episode_id = episode_id.to_string();
        event.correlation_id = episode_id.to_string();
        log.append(event, now)?;
        Ok(())
    }

    /// The live corrections that must shape the next context assembly.
    ///
    /// Expired corrections are dropped; a correction that changes nothing is
    /// never returned as an effect, because "observe only" is not a change.
    pub fn live_context_effects(&self, now: u64) -> Vec<&Correction> {
        self.corrections
            .iter()
            .filter(|c| c.applies_to == AppliesTo::ContextRule || c.applies_to == AppliesTo::Claim)
            .filter(|c| c.expires_at.map(|e| now < e).unwrap_or(true))
            .filter(|c| {
                !c.effect.exclude_claims.is_empty()
                    || c.effect.instruction.is_some()
                    || !c.effect.prefer_claims.is_empty()
            })
            .collect()
    }

    /// What the next context compile must do differently, derived from the live
    /// corrections. This is the minimal path from a correction to a change in
    /// behaviour: the ledger decides, the compiler obeys.
    pub fn correction_plan(&self, now: u64) -> CorrectionPlan {
        let mut plan = CorrectionPlan::default();
        for correction in self.live_context_effects(now) {
            plan.exclude_claims
                .extend(correction.effect.exclude_claims.iter().cloned());
            plan.prefer_claims
                .extend(correction.effect.prefer_claims.iter().cloned());
            if let Some(instruction) = &correction.effect.instruction {
                // A correction may only become an instruction when its source
                // can change the system. Self-introspection shapes ranking and
                // exclusions; it cannot speak with the force of a rule.
                if correction.source.may_change_system() {
                    plan.instructions.push(CorrectionInstruction {
                        text: instruction.clone(),
                        strength: correction.strength,
                        correction_id: correction.correction_id.clone(),
                    });
                }
            }
        }
        plan
    }
}

/// A correction's demand on the next context compile.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CorrectionPlan {
    pub exclude_claims: Vec<String>,
    pub prefer_claims: Vec<String>,
    pub instructions: Vec<CorrectionInstruction>,
}

impl CorrectionPlan {
    pub fn is_empty(&self) -> bool {
        self.exclude_claims.is_empty()
            && self.prefer_claims.is_empty()
            && self.instructions.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CorrectionInstruction {
    pub text: String,
    pub strength: Strength,
    pub correction_id: String,
}


/// Read back the object kind a correction's evidence must be filed as.
pub const EVIDENCE_KIND: ObjectKind = ObjectKind::Evidence;
