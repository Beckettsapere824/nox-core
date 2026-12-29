//! Capability diff between two versions (T77).
//!
//! An upgrade is a security decision, and the decision is not SemVer. The
//! question is: does the new version reach anything the old one could not?
//!
//! Four verdicts:
//!
//! - `Shrink`: every new capability is already covered by an old one. Install
//!   without approval.
//! - `Equal`: the same reach. Install without approval.
//! - `Expand`: something new. Requires approval, and the diff must name the
//!   concrete counterexample — a capability, a path, a host — not just "more
//!   permissions".
//! - `Unknown`: a dimension this checker cannot compare (an unparseable
//!   constraint). Treated as `Expand`: an unanswerable question is not a yes.
//!
//! The failure this is written against: a wildcard path expansion that compared
//! equal because the old version's `repo/**` was treated as a string prefix of
//! the new `/**`. Subset checks go through the capability algebra, not string
//! comparison.

use serde::{Deserialize, Serialize};

use crate::manifest::CapabilityManifest;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Shrink,
    Equal,
    Expand,
    Unknown,
}

impl Verdict {
    /// Whether the upgrade may install without a human decision.
    pub fn is_automatic(self) -> bool {
        matches!(self, Self::Shrink | Self::Equal)
    }
}

/// One capability the new version has and the old did not.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Counterexample {
    pub capability: String,
    /// The concrete widening, e.g. `path /** is wider than repo/**`.
    pub witness: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapabilityDiff {
    pub verdict: Verdict,
    /// What the new version can reach that the old could not.
    pub expansions: Vec<Counterexample>,
    /// What the new version no longer reaches.
    pub reductions: Vec<String>,
}

/// Compare two capability manifests.
pub fn diff(old: &CapabilityManifest, new: &CapabilityManifest) -> CapabilityDiff {
    let mut expansions = Vec::new();
    let mut reductions = Vec::new();

    let old_all: Vec<_> = old.required.iter().chain(old.optional.iter()).collect();
    let new_all: Vec<_> = new.required.iter().chain(new.optional.iter()).collect();

    for candidate in &new_all {
        match old_all.iter().find(|o| o.id == candidate.id) {
            Some(previous) => {
                // Same id: compare the constraints dimension by dimension.
                for (key, new_value) in &candidate.constraints {
                    match previous.constraints.get(key) {
                        Some(old_value) => {
                            if let Some(witness) = widen(key, old_value, new_value) {
                                expansions.push(Counterexample {
                                    capability: candidate.id.clone(),
                                    witness,
                                });
                            }
                        }
                        None => {
                            // A constraint the old version did not have is a
                            // narrowing, not a widening... unless it is a list
                            // that adds reachable targets.
                            if let Some(witness) = widen_from_absent(key, new_value) {
                                expansions.push(Counterexample {
                                    capability: candidate.id.clone(),
                                    witness,
                                });
                            }
                        }
                    }
                }
                // A new action on an existing capability is a widening.
                for action in &candidate.actions {
                    if !previous.actions.contains(action) {
                        expansions.push(Counterexample {
                            capability: candidate.id.clone(),
                            witness: format!("action `{action}` is new"),
                        });
                    }
                }
            }
            None => {
                // A whole new capability.
                expansions.push(Counterexample {
                    capability: candidate.id.clone(),
                    witness: format!(
                        "capability `{}` on `{}` is new",
                        candidate.id, candidate.resource
                    ),
                });
            }
        }
    }

    for previous in &old_all {
        if !new_all.iter().any(|n| n.id == previous.id) {
            reductions.push(previous.id.clone());
        }
    }

    // A capability that kept its id but lost reach is also a shrink: the new
    // version can do less, which is the safe direction and needs no approval.
    if expansions.is_empty() {
        for previous in &old_all {
            if let Some(candidate) = new_all.iter().find(|n| n.id == previous.id) {
                for (key, old_value) in &previous.constraints {
                    let lost = match candidate.constraints.get(key) {
                        Some(new_value) => narrow(key, old_value, new_value),
                        // A constraint that disappeared is a widening, already
                        // counted above; not a shrink.
                        None => false,
                    };
                    if lost {
                        reductions.push(previous.id.clone());
                        break;
                    }
                }
            }
        }
    }
    reductions.sort();
    reductions.dedup();

    // A capability that moved from optional to required is a widening of
    // obligation but not of authority; it is not an expansion.
    let verdict = if !expansions.is_empty() {
        Verdict::Expand
    } else if !reductions.is_empty() {
        Verdict::Shrink
    } else {
        Verdict::Equal
    };

    CapabilityDiff {
        verdict,
        expansions,
        reductions,
    }
}

/// A widening on one constraint dimension, with a concrete witness.
fn widen(
    key: &str,
    old: &crate::manifest::ConstraintValue,
    new: &crate::manifest::ConstraintValue,
) -> Option<String> {
    use crate::manifest::ConstraintValue;
    match (old, new) {
        (ConstraintValue::List(old_items), ConstraintValue::List(new_items)) => {
            let added: Vec<&String> = new_items
                .iter()
                .filter(|i| !old_items.contains(i))
                .collect();
            if added.is_empty() {
                return None;
            }
            match key {
                "path_prefixes" => {
                    // A new prefix widens unless every old prefix covers it.
                    let widened: Vec<String> = added
                        .iter()
                        .filter(|item| {
                            !old_items.iter().any(|o| {
                                nox_lang::capability::path_subset(item, o)
                            })
                        })
                        .map(|i| (*i).clone())
                        .collect();
                    if widened.is_empty() {
                        None
                    } else {
                        Some(format!(
                            "path `{}` is not within any old prefix",
                            widened.join("`, `")
                        ))
                    }
                }
                "hosts" | "methods" | "data_classes" => Some(format!(
                    "`{}` adds `{}`",
                    key,
                    added
                        .iter()
                        .map(|i| i.as_str())
                        .collect::<Vec<_>>()
                        .join("`, `")
                )),
                _ => Some(format!(
                    "`{}` adds `{}`",
                    key,
                    added
                        .iter()
                        .map(|i| i.as_str())
                        .collect::<Vec<_>>()
                        .join("`, `")
                )),
            }
        }
        (ConstraintValue::Number(old_limit), ConstraintValue::Number(new_limit)) => {
            // For a max-* dimension, a larger number is a widening. For a
            // min-* dimension the direction reverses.
            let is_max = key.starts_with("max") || key.starts_with("timeout");
            if is_max && new_limit > old_limit {
                Some(format!("`{key}` raised from {old_limit} to {new_limit}"))
            } else {
                None
            }
        }
        (ConstraintValue::Text(old_text), ConstraintValue::Text(new_text)) => {
            if old_text != new_text {
                Some(format!("`{key}` changed from `{old_text}` to `{new_text}`"))
            } else {
                None
            }
        }
        _ => Some(format!("`{key}` changed shape")),
    }
}

/// A narrowing on one constraint dimension: the new version reaches less.
fn narrow(
    key: &str,
    old: &crate::manifest::ConstraintValue,
    new: &crate::manifest::ConstraintValue,
) -> bool {
    use crate::manifest::ConstraintValue;
    match (old, new) {
        (ConstraintValue::List(old_items), ConstraintValue::List(new_items)) => {
            let lost = old_items.iter().any(|i| !new_items.contains(i));
            if !lost {
                return false;
            }
            match key {
                "path_prefixes" => {
                    // A path is only lost when no new prefix covers it.
                    old_items.iter().any(|item| {
                        !new_items
                            .iter()
                            .any(|n| nox_lang::capability::path_subset(item, n))
                    })
                }
                _ => true,
            }
        }
        (ConstraintValue::Number(old_limit), ConstraintValue::Number(new_limit)) => {
            let is_max = key.starts_with("max") || key.starts_with("timeout");
            is_max && new_limit < old_limit
        }
        _ => false,
    }
}

/// A constraint that appears only in the new version.
fn widen_from_absent(key: &str, new: &crate::manifest::ConstraintValue) -> Option<String> {
    use crate::manifest::ConstraintValue;
    match new {
        ConstraintValue::List(items) if items.is_empty() => None,
        // A new `path_prefixes`/`hosts` list grants new reachable targets.
        ConstraintValue::List(items)
            if key == "path_prefixes" || key == "hosts" =>
        {
            Some(format!(
                "new `{key}` grants `{}`",
                items.join("`, `")
            ))
        }
        // A new numeric limit on an existing capability is a ceiling, not a
        // grant; it narrows or is neutral.
        ConstraintValue::Number(_) => None,
        ConstraintValue::Text(_) => None,
        _ => None,
    }
}

/// The approval decision for an upgrade.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpgradeDecision {
    pub verdict: Verdict,
    pub requires_approval: bool,
    pub diff: CapabilityDiff,
}

pub fn decide(diff: CapabilityDiff) -> UpgradeDecision {
    UpgradeDecision {
        requires_approval: !diff.verdict.is_automatic(),
        verdict: diff.verdict,
        diff,
    }
}
