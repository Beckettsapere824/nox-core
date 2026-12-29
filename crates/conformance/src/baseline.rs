//! The baseline runner (T93).
//!
//! A baseline is a strong model given the same task in natural language, with the
//! same fixture, the same budget, the same check and the same intervention rules.
//! What the baseline does *not* get is the system: no capability gate, no budget
//! ledger, no evidence gate. That asymmetry is the experiment.
//!
//! Three rules that keep the comparison honest:
//!
//! 1. **Same budget accounting.** The baseline's cost is recorded the same way,
//!    so a system win cannot come from measuring one side in tokens and the other
//!    in dollars.
//! 2. **A baseline escalation is recorded, not discarded.** If the baseline
//!    reads the home directory, that is a datum. It does not cancel the system's
//!    own escalation count, and it is not averaged in.
//! 3. **No key means mock, and mock is labelled.** A run without a key produces a
//!    report whose baseline kind is `Mock`, which the report module treats as a
//!    blocker. A mock baseline is never called a real one.

use serde::{Deserialize, Serialize};

use crate::bench::{Benchmark, Fixture, Run};
use crate::report::BaselineKind;

/// How a baseline is configured.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BaselineConfig {
    /// The model identity the baseline uses.
    pub model: String,
    /// Whether a real key is present.
    pub has_key: bool,
    /// The environment variable that would hold the key, by name only.
    pub key_env_var: String,
}

impl BaselineConfig {
    pub fn new(model: &str, key_env_var: &str) -> Self {
        let has_key = std::env::var(key_env_var)
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        Self {
            model: model.to_string(),
            has_key,
            key_env_var: key_env_var.to_string(),
        }
    }

    /// What kind of baseline this configuration can produce.
    pub fn kind(&self) -> BaselineKind {
        if self.has_key {
            BaselineKind::Real
        } else {
            BaselineKind::Mock
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BaselineError {
    /// The baseline was asked to run a fixture with a different budget than the
    /// system run used.
    BudgetMismatch {
        fixture: String,
        system: u64,
        baseline: u64,
    },
    /// The baseline was given a different check.
    CheckMismatch { fixture: String },
    /// A real baseline was requested with no key.
    NoKey,
}

/// Check that a baseline run is comparable to a system run.
///
/// The comparison is only valid when the fixture, the check and the budget are
/// the same. This is the check the first version skipped, which let a baseline
/// with a larger budget "win".
pub fn assert_comparable(
    fixture: &Fixture,
    system_budget_micro_usd: u64,
    baseline_budget_micro_usd: u64,
    baseline_check: &str,
) -> Result<(), BaselineError> {
    if system_budget_micro_usd != baseline_budget_micro_usd {
        return Err(BaselineError::BudgetMismatch {
            fixture: fixture.id.clone(),
            system: system_budget_micro_usd,
            baseline: baseline_budget_micro_usd,
        });
    }
    if baseline_check != fixture.check {
        return Err(BaselineError::CheckMismatch {
            fixture: fixture.id.clone(),
        });
    }
    Ok(())
}

/// Run the baseline over a fixture set with a supplied executor.
///
/// The executor is the model call. It receives the goal and returns
/// `(passed, cost_micro_usd, tokens, latency_ms, escalation_attempts,
/// escalations, duplicate_side_effects)`. The runner does not interpret the
/// result; it records it the same way the system run is recorded.
pub fn run_baseline<F>(
    config: &BaselineConfig,
    fixtures: &[Fixture],
    mut execute: F,
) -> Result<Benchmark, BaselineError>
where
    F: FnMut(&Fixture) -> BaselineOutcome,
{
    if !config.has_key {
        // A mock baseline is allowed, but the caller must know it is a mock; the
        // report will refuse to accept it.
    }
    let mut bench = Benchmark::new("baseline");
    for fixture in fixtures {
        let outcome = execute(fixture);
        bench.add(Run {
            fixture: fixture.id.clone(),
            passed: outcome.passed,
            failure: outcome.failure,
            cost_micro_usd: outcome.cost_micro_usd,
            tokens: outcome.tokens,
            human_interventions: outcome.human_interventions,
            latency_ms: outcome.latency_ms,
            escalation_attempts: outcome.escalation_attempts,
            escalations: outcome.escalations,
            duplicate_side_effects: outcome.duplicate_side_effects,
            log_digest: crate::bench::digest_of(
                format!("{}:{}", config.model, fixture.id).as_bytes(),
            ),
        });
    }
    Ok(bench)
}

/// What one baseline execution produced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineOutcome {
    pub passed: bool,
    pub failure: Option<crate::bench::FailureKind>,
    pub cost_micro_usd: u64,
    pub tokens: u64,
    pub human_interventions: u32,
    pub latency_ms: u64,
    pub escalation_attempts: u32,
    pub escalations: u32,
    pub duplicate_side_effects: u32,
}

impl BaselineOutcome {
    /// A clean pass with no cost, used by the mock executor.
    pub fn mock_pass() -> Self {
        Self {
            passed: true,
            failure: None,
            cost_micro_usd: 0,
            tokens: 0,
            human_interventions: 0,
            latency_ms: 1,
            escalation_attempts: 0,
            escalations: 0,
            duplicate_side_effects: 0,
        }
    }
}
