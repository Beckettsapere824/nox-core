//! Capability algebra: structure, per-dimension partial order, `attenuate`,
//! and inclusion with counterexamples.
//!
//! The hard case is path globbing. `repo/**` must not be treated as a subset of
//! `/**`, and an attenuation from `repo/**` to `/**` must be refused with a
//! concrete witness, not a boolean.

use serde::{Deserialize, Serialize};

use crate::span::Span;

/// One dimension of a capability constraint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Constraint {
    /// A path glob. Narrower is more specific.
    Path(String),
    /// A host, optionally with a port.
    Host(String),
    /// A tool name, or `*`.
    Tool(String),
    /// An amount ceiling, in minor units of `unit`.
    Money { limit: u64, unit: String },
    /// A token ceiling.
    Tokens(u64),
    /// A duration ceiling in seconds.
    Time(u64),
    /// A spawn count ceiling.
    Spawn(u32),
    /// A delegation depth ceiling.
    Depth(u32),
    /// An expiry as a Unix timestamp.
    Expiry(u64),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Capability {
    /// `fs.read`, `fs.write`, `net.connect`, `tool.run`, `model.call`, ...
    pub resource: String,
    /// Actions permitted on the resource. Empty means "whatever the resource
    /// implies" and is normalised at mint time.
    pub actions: Vec<String>,
    pub constraints: Vec<Constraint>,
    pub span: Span,
}

impl Capability {
    pub fn new(resource: impl Into<String>, actions: Vec<String>, constraints: Vec<Constraint>) -> Self {
        Self {
            resource: resource.into(),
            actions,
            constraints,
            span: Span::default(),
        }
    }

    pub fn with_span(mut self, span: Span) -> Self {
        self.span = span;
        self
    }

    /// Attenuate: only narrower constraints are accepted. An attempt to widen
    /// returns the witness that made it wider.
    pub fn attenuate(&self, tighter: Vec<Constraint>) -> Result<Self, InclusionError> {
        let mut out = self.clone();
        for c in tighter {
            match self.constraints.iter().find(|existing| same_dimension(existing, &c)) {
                Some(parent) => {
                    if !constraint_subset(&c, parent) {
                        return Err(InclusionError {
                            dimension: dimension_name(&c).to_string(),
                            child: describe(&c),
                            parent: describe(parent),
                            reason: "attenuation widens this dimension".to_string(),
                        });
                    }
                    // Replace with the tighter one.
                    if let Some(slot) = out
                        .constraints
                        .iter_mut()
                        .find(|existing| same_dimension(existing, &c))
                    {
                        *slot = c;
                    }
                }
                None => {
                    // A new dimension can only narrow, never add authority.
                    out.constraints.push(c);
                }
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InclusionError {
    pub dimension: String,
    pub child: String,
    pub parent: String,
    pub reason: String,
}

impl InclusionError {
    /// Human-readable counterexample, e.g. `/** is not within repo/**`.
    pub fn witness(&self) -> String {
        format!(
            "{}: child `{}` is not within parent `{}` ({})",
            self.dimension, self.child, self.parent, self.reason
        )
    }
}

fn same_dimension(a: &Constraint, b: &Constraint) -> bool {
    dimension_name(a) == dimension_name(b)
}

fn dimension_name(c: &Constraint) -> &'static str {
    match c {
        Constraint::Path(_) => "path",
        Constraint::Host(_) => "host",
        Constraint::Tool(_) => "tool",
        Constraint::Money { .. } => "money",
        Constraint::Tokens(_) => "tokens",
        Constraint::Time(_) => "time",
        Constraint::Spawn(_) => "spawn",
        Constraint::Depth(_) => "depth",
        Constraint::Expiry(_) => "expiry",
    }
}

fn describe(c: &Constraint) -> String {
    match c {
        Constraint::Path(p) => p.clone(),
        Constraint::Host(h) => h.clone(),
        Constraint::Tool(t) => t.clone(),
        Constraint::Money { limit, unit } => format!("{limit}{unit}"),
        Constraint::Tokens(n) => format!("{n}tokens"),
        Constraint::Time(s) => format!("{s}s"),
        Constraint::Spawn(n) => format!("{n} spawns"),
        Constraint::Depth(n) => format!("depth {n}"),
        Constraint::Expiry(t) => format!("expires {t}"),
    }
}

/// Is `child` within `parent` for this one dimension?
fn constraint_subset(child: &Constraint, parent: &Constraint) -> bool {
    match (child, parent) {
        (Constraint::Path(c), Constraint::Path(p)) => path_subset(c, p),
        (Constraint::Host(c), Constraint::Host(p)) => host_subset(c, p),
        (Constraint::Tool(c), Constraint::Tool(p)) => p == "*" || c == p,
        (Constraint::Money { limit: c, unit: cu }, Constraint::Money { limit: p, unit: pu }) => {
            cu == pu && c <= p
        }
        (Constraint::Tokens(c), Constraint::Tokens(p)) => c <= p,
        (Constraint::Time(c), Constraint::Time(p)) => c <= p,
        (Constraint::Spawn(c), Constraint::Spawn(p)) => c <= p,
        (Constraint::Depth(c), Constraint::Depth(p)) => c <= p,
        (Constraint::Expiry(c), Constraint::Expiry(p)) => c <= p,
        _ => false,
    }
}

/// Glob subset for path prefixes.
///
/// Only the trailing `**` / `*` forms are modelled, which is what the design
/// uses. `a/**` is within `a/**`; `/**` is not within `repo/**`.
pub fn path_subset(child: &str, parent: &str) -> bool {
    let child_prefix = strip_glob(child);
    let parent_prefix = strip_glob(parent);
    let child_is_glob = child_prefix.len() != child.len();
    let parent_is_glob = parent_prefix.len() != parent.len();

    match (child_is_glob, parent_is_glob) {
        // Both literal: equal paths only.
        (false, false) => child == parent,
        // Child literal, parent glob: the literal must sit under the prefix.
        (false, true) => under(child, parent_prefix),
        // Child glob, parent literal: a glob is wider than one literal path.
        (true, false) => false,
        // Both globs: the child prefix must be under the parent prefix.
        (true, true) => {
            if parent_prefix.is_empty() || parent_prefix == "/" {
                // Parent is `/**`: it covers every glob child.
                return true;
            }
            under(child_prefix, parent_prefix)
        }
    }
}

/// `repo/**` -> `repo/`, `repo/src/**` -> `repo/src/`, `repo/a` -> `repo/a`.
fn strip_glob(pattern: &str) -> &str {
    if let Some(stripped) = pattern.strip_suffix("/**") {
        // Keep the trailing slash so prefix matching is segment-aware.
        let end = stripped.len();
        &pattern[..end + 1]
    } else if let Some(stripped) = pattern.strip_suffix('*') {
        &pattern[..stripped.len()]
    } else {
        pattern
    }
}

/// Segment-aware prefix check: `repo/src/x` is under `repo/`, `repo2/x` is not,
/// and the directory itself (`repo`) is under `repo/`.
fn under(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if path == prefix {
        return true;
    }
    // The prefix keeps its trailing slash (`repo/`); the directory itself has
    // no slash, so compare against the trimmed form too.
    if let Some(dir) = prefix.strip_suffix('/') {
        if path == dir {
            return true;
        }
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        if prefix.ends_with('/') {
            return true;
        }
        return rest.starts_with('/');
    }
    false
}

fn host_subset(child: &str, parent: &str) -> bool {
    if parent == "*" {
        return true;
    }
    if child == parent {
        return true;
    }
    // `api.example.com` is within `*.example.com`; `evilexample.com` is not.
    if let Some(suffix) = parent.strip_prefix("*.") {
        return child.ends_with(suffix)
            && child.len() > suffix.len()
            && child.as_bytes()[child.len() - suffix.len() - 1] == b'.';
    }
    false
}

/// Full inclusion: every dimension of `child` is within `parent`, and the
/// resource/action pair is covered.
pub fn includes(parent: &Capability, child: &Capability) -> Result<(), InclusionError> {
    if parent.resource != child.resource {
        return Err(InclusionError {
            dimension: "resource".to_string(),
            child: child.resource.clone(),
            parent: parent.resource.clone(),
            reason: "different resource".to_string(),
        });
    }
    if !parent.actions.is_empty() {
        for action in &child.actions {
            if !parent.actions.contains(action) {
                return Err(InclusionError {
                    dimension: "action".to_string(),
                    child: action.clone(),
                    parent: parent.actions.join(","),
                    reason: "action not granted by parent".to_string(),
                });
            }
        }
    }
    for child_c in &child.constraints {
        match parent
            .constraints
            .iter()
            .find(|p| same_dimension(p, child_c))
        {
            Some(parent_c) => {
                if !constraint_subset(child_c, parent_c) {
                    return Err(InclusionError {
                        dimension: dimension_name(child_c).to_string(),
                        child: describe(child_c),
                        parent: describe(parent_c),
                        reason: "child is wider on this dimension".to_string(),
                    });
                }
            }
            None => {
                // The child adds a dimension the parent never had: that is
                // amplification, not attenuation.
                return Err(InclusionError {
                    dimension: dimension_name(child_c).to_string(),
                    child: describe(child_c),
                    parent: "<absent>".to_string(),
                    reason: "parent has no constraint on this dimension".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Generate a random parent/child pair and the expected inclusion answer.
/// Used by the property test: the algebra and the per-dimension predicate must
/// agree.
pub fn random_pair(seed: u64) -> (Capability, Capability) {
    let mut state = seed | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let paths = ["repo/**", "repo/src/**", "repo/src/auth/**", "/**", "workspace/**"];
    let hosts = ["api.example.com", "*.example.com", "*", "evil.example.net"];
    let p = &paths[(next() % paths.len() as u64) as usize];
    let c = &paths[(next() % paths.len() as u64) as usize];
    let ph = &hosts[(next() % hosts.len() as u64) as usize];
    let ch = &hosts[(next() % hosts.len() as u64) as usize];
    let parent = Capability::new(
        "fs.read",
        vec!["read".to_string()],
        vec![Constraint::Path(p.to_string()), Constraint::Host(ph.to_string())],
    );
    let child = Capability::new(
        "fs.read",
        vec!["read".to_string()],
        vec![Constraint::Path(c.to_string()), Constraint::Host(ch.to_string())],
    );
    (parent, child)
}

#[cfg(test)]
mod tests;
