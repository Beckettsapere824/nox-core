//! One service inventory, three carriers (T81).
//!
//! The system definition must not exist three times. A dev app, a VM image and
//! an ISO all boot the same services in the same order, so this module is the
//! single list: names, binaries, readiness checks, restart policy and the
//! ordering constraints between them. The Nix flake generates systemd units from
//! this list, and the same list is what the flake check compares against, so a
//! change in one place cannot silently drift from the others.
//!
//! Ordering is data, not prose: `after` and `requires` are declared per service
//! and the module refuses a list with a cycle or with a service that requires
//! something not in the list.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A service in the agent system.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    /// The unit name without the `.service` suffix.
    pub name: String,
    pub binary: String,
    /// `notify` when the daemon reports readiness itself, `simple` otherwise.
    pub unit_type: String,
    pub description: String,
    /// Units that must be started before this one.
    pub after: Vec<String>,
    /// Units whose failure stops this one.
    pub requires: Vec<String>,
    /// `always`, `on-failure`, `no`.
    pub restart: String,
    /// The readiness check, as a command a human can run.
    pub health: String,
}

impl ServiceSpec {
    pub fn new(name: &str, binary: &str, description: &str) -> Self {
        Self {
            name: name.to_string(),
            binary: binary.to_string(),
            unit_type: "notify".to_string(),
            description: description.to_string(),
            after: Vec::new(),
            requires: Vec::new(),
            restart: "on-failure".to_string(),
            health: format!("{binary} --health"),
        }
    }

    pub fn after(mut self, units: &[&str]) -> Self {
        self.after = units.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn requires(mut self, units: &[&str]) -> Self {
        self.requires = units.iter().map(|s| s.to_string()).collect();
        self
    }
}

/// The agent system: the one list.
pub fn services() -> Vec<ServiceSpec> {
    vec![
        ServiceSpec::new("safetyd", "safetyd", "capability registry, revocation, budget ledger")
            .after(&[])
            .requires(&[]),
        ServiceSpec::new("memoryd", "memoryd", "event log, object store, context compiler")
            .after(&["safetyd"])
            .requires(&["safetyd"]),
        ServiceSpec::new("agentd", "agentd", "principals, instances, durable workflow")
            .after(&["safetyd", "memoryd"])
            .requires(&["safetyd", "memoryd"]),
        ServiceSpec::new("modeld", "modeld", "model backends and routing")
            .after(&["safetyd"])
            .requires(&["safetyd"]),
        ServiceSpec::new("toolbroker", "toolbroker", "tool registry, credentials, devices")
            .after(&["safetyd", "agentd"])
            .requires(&["safetyd", "agentd"]),
        ServiceSpec::new("packaged", "packaged", "package install, generation, rollback")
            .after(&["safetyd", "memoryd"])
            .requires(&["safetyd", "memoryd"]),
    ]
}

/// The target that pulls the whole set.
pub const TARGET: &str = "agent-system.target";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InventoryError {
    DuplicateService(String),
    /// A dependency names a service that is not in the list.
    UnknownDependency { service: String, dependency: String },
    /// The dependency graph has a cycle.
    Cycle(Vec<String>),
    Empty,
    /// A service has no health check, so readiness cannot be asserted.
    MissingHealth(String),
}

/// Validate the inventory. Called by the flake check and by the daemon at boot.
pub fn validate(services: &[ServiceSpec]) -> Result<(), InventoryError> {
    if services.is_empty() {
        return Err(InventoryError::Empty);
    }
    let mut seen = BTreeMap::new();
    for service in services {
        if seen.insert(service.name.clone(), service).is_some() {
            return Err(InventoryError::DuplicateService(service.name.clone()));
        }
        if service.health.trim().is_empty() {
            return Err(InventoryError::MissingHealth(service.name.clone()));
        }
    }
    for service in services {
        for dependency in service.after.iter().chain(service.requires.iter()) {
            if !seen.contains_key(dependency) {
                return Err(InventoryError::UnknownDependency {
                    service: service.name.clone(),
                    dependency: dependency.clone(),
                });
            }
        }
    }
    // Depth-first cycle detection over `after`.
    let mut visiting: Vec<String> = Vec::new();
    let mut done: Vec<String> = Vec::new();
    for service in services {
        if done.contains(&service.name) {
            continue;
        }
        if let Some(cycle) = visit(&service.name, services, &mut visiting, &mut done) {
            return Err(InventoryError::Cycle(cycle));
        }
    }
    Ok(())
}

fn visit(
    name: &str,
    services: &[ServiceSpec],
    visiting: &mut Vec<String>,
    done: &mut Vec<String>,
) -> Option<Vec<String>> {
    if visiting.iter().any(|n| n == name) {
        let start = visiting.iter().position(|n| n == name).unwrap_or(0);
        let mut cycle: Vec<String> = visiting[start..].to_vec();
        cycle.push(name.to_string());
        return Some(cycle);
    }
    if done.iter().any(|n| n == name) {
        return None;
    }
    visiting.push(name.to_string());
    if let Some(service) = services.iter().find(|s| s.name == name) {
        for dependency in &service.after {
            if let Some(cycle) = visit(dependency, services, visiting, done) {
                return Some(cycle);
            }
        }
    }
    visiting.pop();
    done.push(name.to_string());
    None
}

/// A start order that respects every `after` and `requires` edge.
pub fn start_order(services: &[ServiceSpec]) -> Vec<String> {
    let mut done: Vec<String> = Vec::new();
    let mut order: Vec<String> = Vec::new();
    for service in services {
        order_visit(&service.name, services, &mut done, &mut order);
    }
    order
}

fn order_visit(
    name: &str,
    services: &[ServiceSpec],
    done: &mut Vec<String>,
    order: &mut Vec<String>,
) {
    if done.iter().any(|n| n == name) {
        return;
    }
    done.push(name.to_string());
    if let Some(service) = services.iter().find(|s| s.name == name) {
        for dependency in service.after.iter().chain(service.requires.iter()) {
            order_visit(dependency, services, done, order);
        }
    }
    if !order.iter().any(|n| n == name) {
        order.push(name.to_string());
    }
}

/// Render one systemd unit from the inventory.
pub fn render_unit(service: &ServiceSpec) -> String {
    let mut out = String::new();
    out.push_str("[Unit]\n");
    out.push_str(&format!("Description={}\n", service.description));
    if !service.after.is_empty() {
        out.push_str(&format!(
            "After={}\n",
            service
                .after
                .iter()
                .map(|s| format!("{s}.service"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    if !service.requires.is_empty() {
        out.push_str(&format!(
            "Requires={}\n",
            service
                .requires
                .iter()
                .map(|s| format!("{s}.service"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    out.push_str("\n[Service]\n");
    out.push_str(&format!("Type={}\n", service.unit_type));
    out.push_str(&format!("ExecStart=/run/current-system/sw/bin/{}\n", service.binary));
    out.push_str(&format!("Restart={}\n", service.restart));
    out.push_str("RestartSec=2\n");
    out.push_str("StateDirectory=noesyx/%n\n");
    out.push_str("\n[Install]\n");
    out.push_str(&format!("WantedBy={TARGET}\n"));
    out
}

/// Render the target that wants every service.
pub fn render_target(services: &[ServiceSpec]) -> String {
    let mut out = String::new();
    out.push_str("[Unit]\n");
    out.push_str("Description=Nox agent system\n");
    out.push_str(&format!(
        "Wants={}\n",
        services
            .iter()
            .map(|s| format!("{}.service", s.name))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    out.push_str("\n[Install]\n");
    out.push_str("WantedBy=multi-user.target\n");
    out
}

/// The inventory as a stable string, used by the flake check to compare the
/// three carriers. If a dev run and a VM run disagree here, they are not the
/// same system.
pub fn fingerprint(services: &[ServiceSpec]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    // Sort by name so the fingerprint describes the set, not the declaration
    // order. The start order is derived, not stored.
    let mut by_name: Vec<&ServiceSpec> = services.iter().collect();
    by_name.sort_by(|a, b| a.name.cmp(&b.name));
    for service in by_name {
        hasher.update(service.name.as_bytes());
        hasher.update(service.binary.as_bytes());
        hasher.update(service.unit_type.as_bytes());
        for after in &service.after {
            hasher.update(after.as_bytes());
        }
        for requires in &service.requires {
            hasher.update(requires.as_bytes());
        }
    }
    let out = hasher.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
