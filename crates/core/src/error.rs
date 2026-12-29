use serde::{Deserialize, Serialize};

/// Eight kernel invariants. Enforcement lives outside the agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Invariant {
    /// I1 capability does not amplify.
    CapabilityNoAmplify,
    /// I2 budget is conserved and cannot overspend.
    BudgetConserved,
    /// I3 revoked capability is unreachable.
    RevokedUnreachable,
    /// I4 untrusted data does not change control flow.
    UntrustedNoControl,
    /// I5 protocol does not drift.
    ProtocolNoDrift,
    /// I6 replay is consistent.
    ReplayConsistent,
    /// I7 failure is supervisable; infinite retry is inexpressible.
    FailureSupervisable,
    /// I8 self-report is not completion.
    EvidenceIndependent,
}

impl Invariant {
    pub fn code(self) -> &'static str {
        match self {
            Self::CapabilityNoAmplify => "I1",
            Self::BudgetConserved => "I2",
            Self::RevokedUnreachable => "I3",
            Self::UntrustedNoControl => "I4",
            Self::ProtocolNoDrift => "I5",
            Self::ReplayConsistent => "I6",
            Self::FailureSupervisable => "I7",
            Self::EvidenceIndependent => "I8",
        }
    }
}

/// Typed instance failures from design/01 §5.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Crash,
    Timeout,
    BudgetExhausted,
    PolicyDenied,
    Revoked,
    EvidenceInvalid,
    ModelFailure,
    ExternalFailure,
    HumanRejected,
    ProtocolViolation,
    CompensationFailed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoreError {
    EmptyId { id_kind: String },
    IllegalTransition {
        from: String,
        to: String,
    },
    InvariantViolation {
        invariant: Invariant,
        detail: String,
    },
}

impl CoreError {
    pub fn illegal_transition(from: impl Into<String>, to: impl Into<String>) -> Self {
        Self::IllegalTransition {
            from: from.into(),
            to: to.into(),
        }
    }
}
