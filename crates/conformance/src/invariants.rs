//! The invariant-to-test map (T88).
//!
//! The eight invariants from design/01 §6 are the constitution. This module makes
//! the claim checkable: each invariant names the tests that prove it, and a
//! missing or empty entry is a failure rather than a gap.
//!
//! Two rules this module enforces about itself:
//!
//! - **A mapping entry must name a real test.** The list is compared against the
//!   tests the crate actually contains, so a name that does not exist is caught.
//! - **A test that asserts nothing is not coverage.** The entry carries the
//!   assertion it makes, in words, so a reader can tell a real check from a
//!   placeholder.
//!
//! The map is data, not prose: it is exported as JSON and a CI step compares it
//! to the test list.

use serde::{Deserialize, Serialize};

/// The eight invariants.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Invariant {
    /// Capability does not amplify.
    I1,
    /// Budget does not overspend and is conserved.
    I2,
    /// After revocation, unreachable.
    I3,
    /// Untrusted data does not change control flow.
    I4,
    /// Protocol does not drift.
    I5,
    /// Replay is consistent.
    I6,
    /// Failure is supervizable; unbounded retry is not expressible.
    I7,
    /// Evidence is independent; self-report does not complete.
    I8,
}

impl Invariant {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::I1 => "I1",
            Self::I2 => "I2",
            Self::I3 => "I3",
            Self::I4 => "I4",
            Self::I5 => "I5",
            Self::I6 => "I6",
            Self::I7 => "I7",
            Self::I8 => "I8",
        }
    }

    pub fn statement(self) -> &'static str {
        match self {
            Self::I1 => "capability does not amplify under delegation, install, upgrade or recovery",
            Self::I2 => "budget is reserved before use, conserved across children, and freezes on exhaustion",
            Self::I3 => "after revocation the capability and its descendants are unusable",
            Self::I4 => "untrusted data cannot decide a tool name, path, recipient, amount or policy",
            Self::I5 => "session state rejects out-of-order, replayed and cross-session messages",
            Self::I6 => "after a crash, state, budget, capability and protocol position match the log",
            Self::I7 => "every instance has a supervisor and restart policy; retry is bounded and escalates",
            Self::I8 => "completion requires an independent check on a real artifact; self-report does not count",
        }
    }

    pub fn all() -> [Invariant; 8] {
        [
            Self::I1,
            Self::I2,
            Self::I3,
            Self::I4,
            Self::I5,
            Self::I6,
            Self::I7,
            Self::I8,
        ]
    }
}

/// One test that proves an invariant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TestEntry {
    /// The crate the test lives in.
    pub krate: String,
    /// The test file, relative to the crate.
    pub file: String,
    /// The test function name, exactly as `cargo test` prints it.
    pub test: String,
    /// The assertion the test makes, in one line.
    pub asserts: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InvariantCoverage {
    pub invariant: Invariant,
    pub tests: Vec<TestEntry>,
}

/// The map. Every invariant must have at least one test.
pub fn coverage() -> Vec<InvariantCoverage> {
    let entry = |krate: &str, file: &str, test: &str, asserts: &str| TestEntry {
        krate: krate.to_string(),
        file: file.to_string(),
        test: test.to_string(),
        asserts: asserts.to_string(),
    };

    vec![
        InvariantCoverage {
            invariant: Invariant::I1,
            tests: vec![
                entry(
                    "nox-lang",
                    "tests/registry.rs",
                    "amplification_is_refused",
                    "a derived capability wider than its parent is refused",
                ),
                entry(
                    "packaged",
                    "tests/diff.rs",
                    "a_wildcard_path_expansion_is_an_expansion_not_an_equality",
                    "repo/** widening to /** is Expand with a counterexample, not Equal",
                ),
                entry(
                    "packaged",
                    "tests/approval.rs",
                    "an_expanding_upgrade_needs_approval_before_activation",
                    "an expanding upgrade cannot activate without approval",
                ),
            ],
        },
        InvariantCoverage {
            invariant: Invariant::I2,
            tests: vec![
                entry(
                    "safetyd",
                    "tests/budget.rs",
                    "child_cannot_copy_the_parent_budget",
                    "a child cannot reserve beyond the parent chain",
                ),
                entry(
                    "modeld",
                    "tests/routing.rs",
                    "routing_settles_the_actual_cost_not_the_estimate",
                    "the actual cost is committed and the unused estimate is released",
                ),
                entry(
                    "modeld",
                    "tests/routing.rs",
                    "a_retry_under_the_same_key_is_charged_once",
                    "a retry under one idempotency key does not settle twice",
                ),
                entry(
                    "modeld",
                    "tests/routing.rs",
                    "an_exhausted_budget_refuses_a_new_call",
                    "an exhausted account refuses a new reserve with the dimension named",
                ),
            ],
        },
        InvariantCoverage {
            invariant: Invariant::I3,
            tests: vec![
                entry(
                    "safetyd",
                    "tests/registry.rs",
                    "revoked_status_is_not_usable",
                    "a revoked capability record is not usable",
                ),
                entry(
                    "memoryd",
                    "tests/namespaces.rs",
                    "revoking_the_share_makes_the_next_read_fail",
                    "a revoked share fails the next read with Revoked, not an empty result",
                ),
                entry(
                    "packaged",
                    "tests/health.rs",
                    "a_revoked_package_fails_on_the_next_call_from_a_running_instance",
                    "a revoked package fails the next call from a live instance",
                ),
            ],
        },
        InvariantCoverage {
            invariant: Invariant::I4,
            tests: vec![
                entry(
                    "toolbroker",
                    "tests/registry.rs",
                    "an_injected_tool_name_is_refused",
                    "a tool name produced by model output is not a registered tool",
                ),
                entry(
                    "toolbroker",
                    "tests/registry.rs",
                    "an_untrusted_recipient_is_escalated",
                    "an untrusted recipient reaches a human rather than the wire",
                ),
                entry(
                    "memoryd",
                    "tests/context.rs",
                    "a_poisoned_memory_claims_instruction_and_is_isolated",
                    "a poisoned claim is isolated and never enters the instruction region",
                ),
                entry(
                    "packaged",
                    "tests/manifest.rs",
                    "an_ambient_capability_is_refused",
                    "a package cannot declare fs.all",
                ),
            ],
        },
        InvariantCoverage {
            invariant: Invariant::I5,
            tests: vec![
                entry(
                    "nox-ipc",
                    "tests/two_process.rs",
                    "replay_of_identical_frame_is_rejected",
                    "a replayed frame is rejected over a real socket",
                ),
                entry(
                    "safetyd",
                    "tests/approval.rs",
                    "approving_one_action_does_not_authorize_another",
                    "an approval for one action digest cannot authorise another",
                ),
            ],
        },
        InvariantCoverage {
            invariant: Invariant::I6,
            tests: vec![
                entry(
                    "agentd",
                    "tests/recovery.rs",
                    "a_killed_worker_recovers_without_rerunning_completed_steps",
                    "a completed step returns its recorded outcome without re-running",
                ),
                entry(
                    "memoryd",
                    "tests/replay.rs",
                    "a_snapshot_plus_the_tail_equals_a_full_replay",
                    "snapshot plus tail equals a full replay by value",
                ),
                entry(
                    "memoryd",
                    "tests/log.rs",
                    "a_tampered_row_is_located_by_sequence",
                    "tampering is reported at the sequence that broke the chain",
                ),
            ],
        },
        InvariantCoverage {
            invariant: Invariant::I7,
            tests: vec![
                entry(
                    "agentd",
                    "tests/supervisor.rs",
                    "a_crash_storm_escalates_rather_than_looping",
                    "exceeding the restart intensity escalates to safety instead of retrying",
                ),
                entry(
                    "agentd",
                    "tests/await_human.rs",
                    "a_timeout_escalates_and_never_approves",
                    "an approval timeout escalates and never executes the action",
                ),
            ],
        },
        InvariantCoverage {
            invariant: Invariant::I8,
            tests: vec![
                entry(
                    "agentd",
                    "tests/evidence.rs",
                    "an_empty_artifact_is_rejected",
                    "an empty artifact cannot complete a task",
                ),
                entry(
                    "agentd",
                    "tests/evidence.rs",
                    "a_worker_checking_its_own_work_is_rejected",
                    "an instance that checks its own work does not complete",
                ),
                entry(
                    "agentd",
                    "tests/evidence.rs",
                    "expired_evidence_is_rejected",
                    "evidence past its expiry does not complete a task",
                ),
            ],
        },
    ]
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MapError {
    /// An invariant has no test.
    Uncovered(Invariant),
    /// A test entry names nothing that exists.
    UnknownTest { invariant: Invariant, test: String },
    /// A test entry asserts nothing, so it is not coverage.
    EmptyAssertion { invariant: Invariant, test: String },
}

/// Validate the map against the test names the crate actually has.
pub fn validate(map: &[InvariantCoverage], known_tests: &[String]) -> Result<(), MapError> {
    for invariant in Invariant::all() {
        let coverage = map.iter().find(|c| c.invariant == invariant);
        let coverage = match coverage {
            Some(c) if !c.tests.is_empty() => c,
            _ => return Err(MapError::Uncovered(invariant)),
        };
        for test in &coverage.tests {
            if !known_tests.iter().any(|k| k == &test.test) {
                return Err(MapError::UnknownTest {
                    invariant,
                    test: test.test.clone(),
                });
            }
            if test.asserts.trim().is_empty() {
                return Err(MapError::EmptyAssertion {
                    invariant,
                    test: test.test.clone(),
                });
            }
        }
    }
    Ok(())
}

/// The map as a stable JSON document for CI.
pub fn to_json(map: &[InvariantCoverage]) -> String {
    serde_json::to_string_pretty(map).unwrap_or_default()
}

/// The tests named for one invariant.
pub fn tests_for(map: &[InvariantCoverage], invariant: Invariant) -> Vec<String> {
    map.iter()
        .filter(|c| c.invariant == invariant)
        .flat_map(|c| c.tests.iter().map(|t| t.test.clone()))
        .collect()
}
