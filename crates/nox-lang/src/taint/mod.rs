//! Taint and provenance, with sink policy (I4: untrusted data does not change
//! control flow).
//!
//! The rule is not "untrusted data is forbidden". It is: an untrusted value may
//! become a *value*, but it may not become a tool name, a path, a recipient, an
//! amount, a policy, or a code target. Those are sinks, and a tainted sink
//! argument is refused or escalated to a human.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::span::Span;

/// Where a value came from. Labels only ever accumulate.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    System,
    User,
    Thinking,
    Tool,
    Web,
    Mail,
    Memory,
    Package,
    Model,
}

impl Origin {
    /// Sources whose content an outside party controls.
    pub fn is_untrusted(self) -> bool {
        matches!(
            self,
            Origin::Web | Origin::Mail | Origin::Tool | Origin::Memory | Origin::Model | Origin::Package
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Origin::System => "system",
            Origin::User => "user",
            Origin::Thinking => "thinking",
            Origin::Tool => "tool",
            Origin::Web => "web",
            Origin::Mail => "mail",
            Origin::Memory => "memory",
            Origin::Package => "package",
            Origin::Model => "model",
        }
    }
}

/// Provenance of one value: the set of origins it derives from.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    origins: BTreeSet<Origin>,
}

impl Provenance {
    pub fn trusted() -> Self {
        let mut origins = BTreeSet::new();
        origins.insert(Origin::System);
        Self { origins }
    }

    pub fn from(origin: Origin) -> Self {
        let mut origins = BTreeSet::new();
        origins.insert(origin);
        Self { origins }
    }

    pub fn union(&self, other: &Provenance) -> Self {
        let mut origins = self.origins.clone();
        origins.extend(other.origins.iter().copied());
        Self { origins }
    }

    pub fn is_untrusted(&self) -> bool {
        self.origins.iter().any(|o| o.is_untrusted())
    }

    /// A user confirmation of a value makes it trusted for sinks; the model's
    /// own output never does.
    pub fn confirmed_by_user(&self) -> Self {
        if self.origins.contains(&Origin::User) && !self.is_untrusted() {
            return self.clone();
        }
        Self::from(Origin::User)
    }

    pub fn labels(&self) -> Vec<&'static str> {
        self.origins.iter().map(|o| o.as_str()).collect()
    }
}

/// Sinks: the positions where an untrusted value changes what the system does.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sink {
    ToolName,
    Path,
    Recipient,
    Amount,
    Code,
    Policy,
    Url,
    Command,
}

impl Sink {
    pub fn as_str(self) -> &'static str {
        match self {
            Sink::ToolName => "tool name",
            Sink::Path => "path",
            Sink::Recipient => "recipient",
            Sink::Amount => "amount",
            Sink::Code => "code",
            Sink::Policy => "policy",
            Sink::Url => "url",
            Sink::Command => "command",
        }
    }

    /// Sinks where a tainted argument is refused outright, even with approval.
    pub fn is_hard_deny(self) -> bool {
        matches!(self, Sink::Policy | Sink::Code | Sink::ToolName | Sink::Command)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SinkDecision {
    Allow,
    /// Escalate to a human with the exact value and its provenance.
    NeedsHuman {
        sink: Sink,
        value: String,
        labels: Vec<&'static str>,
    },
    Deny {
        sink: Sink,
        value: String,
        labels: Vec<&'static str>,
    },
}

/// Decide one sink argument.
pub fn check_sink(sink: Sink, value: &str, provenance: &Provenance) -> SinkDecision {
    if !provenance.is_untrusted() {
        return SinkDecision::Allow;
    }
    if sink.is_hard_deny() {
        return SinkDecision::Deny {
            sink,
            value: value.to_string(),
            labels: provenance.labels(),
        };
    }
    SinkDecision::NeedsHuman {
        sink,
        value: value.to_string(),
        labels: provenance.labels(),
    }
}

/// One sink argument in a program, with the span for the diagnostic.
#[derive(Clone, Debug)]
pub struct SinkUse {
    pub sink: Sink,
    pub value: String,
    pub provenance: Provenance,
    pub span: Span,
}

/// Result of checking a set of sink uses.
#[derive(Clone, Debug, Default)]
pub struct SinkReport {
    pub denials: Vec<(SinkUse, SinkDecision)>,
    pub escalations: Vec<(SinkUse, SinkDecision)>,
}

impl SinkReport {
    pub fn has_denials(&self) -> bool {
        !self.denials.is_empty()
    }

    pub fn is_clean(&self) -> bool {
        self.denials.is_empty() && self.escalations.is_empty()
    }
}

pub fn check_sink_uses(uses: &[SinkUse]) -> SinkReport {
    let mut report = SinkReport::default();
    for u in uses {
        match check_sink(u.sink, &u.value, &u.provenance) {
            SinkDecision::Allow => {}
            decision @ SinkDecision::Deny { .. } => report.denials.push((u.clone(), decision)),
            decision @ SinkDecision::NeedsHuman { .. } => {
                report.escalations.push((u.clone(), decision))
            }
        }
    }
    report
}

/// True when reading an untrusted source must demote the instance: its
/// consequential capabilities are frozen until the plan is re-derived.
pub fn requires_demotion(origin: Origin) -> bool {
    origin.is_untrusted()
}

#[cfg(test)]
mod tests;
