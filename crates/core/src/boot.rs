//! Boot readiness and service gating (T82).
//!
//! A unit being "started" is not the same as being ready. This module models the
//! gate the daemons consult, and it is where the ordering rule becomes
//! enforceable rather than advisory:
//!
//! - **No spawn before safetyd is ready.** agentd may start, but it may not
//!   accept a spawn request while safetyd is not ready; it stays in read-only
//!   diagnostic mode.
//! - **No consequential action without a writable event log.** If memoryd is not
//!   ready, history can still be shown and exported, but an action with a side
//!   effect is refused.
//! - **A missing model backend degrades, it does not brick.** The system still
//!   boots to a shell; deterministic tools, files, rollback and approval work.
//! - **A missing toolbroker blocks tools, not planning.** Thinking may plan and
//!   wait; it may not reach around the broker.
//!
//! Restart policy is part of the inventory: a service with `restart=always` comes
//! back after a kill, and the gate reflects the restarted state.

use std::collections::BTreeMap;

use crate::inventory::ServiceSpec;

/// The readiness of one service.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    /// Not started.
    Down,
    /// The process is up but has not reported readiness.
    Starting,
    /// Ready to serve.
    Ready,
    /// Up and serving, but a dependency is missing. Usable with reduced function.
    Degraded,
    /// Was ready, then failed.
    Failed,
}

impl Readiness {
    pub fn is_serving(self) -> bool {
        matches!(self, Self::Ready | Self::Degraded)
    }
}

/// The whole system's readiness.
#[derive(Clone, Debug, Default)]
pub struct BootState {
    readiness: BTreeMap<String, Readiness>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GateError {
    /// safetyd is not ready, so a spawn is refused.
    SafetyNotReady { readiness: Readiness },
    /// memoryd is not ready, so a consequential action is refused.
    EventLogNotReady { readiness: Readiness },
    /// toolbroker is not ready, so a tool call is refused.
    BrokerNotReady { readiness: Readiness },
    /// The service is unknown to the inventory.
    UnknownService(String),
}

impl BootState {
    pub fn new(services: &[ServiceSpec]) -> Self {
        let mut readiness = BTreeMap::new();
        for service in services {
            readiness.insert(service.name.clone(), Readiness::Down);
        }
        Self { readiness }
    }

    pub fn set(&mut self, service: &str, readiness: Readiness) -> Result<(), GateError> {
        if !self.readiness.contains_key(service) {
            return Err(GateError::UnknownService(service.to_string()));
        }
        self.readiness.insert(service.to_string(), readiness);
        Ok(())
    }

    pub fn get(&self, service: &str) -> Option<Readiness> {
        self.readiness.get(service).copied()
    }

    /// Every service is serving (ready or degraded).
    pub fn all_serving(&self) -> bool {
        self.readiness.values().all(|r| r.is_serving())
    }

    /// Which services are not serving, for a boot report.
    pub fn not_serving(&self) -> Vec<(String, Readiness)> {
        self.readiness
            .iter()
            .filter(|(_, r)| !r.is_serving())
            .map(|(name, r)| (name.clone(), *r))
            .collect()
    }

    /// The system is usable in the reduced sense: safetyd and memoryd are
    /// serving, whatever else is missing.
    pub fn core_usable(&self) -> bool {
        self.get("safetyd").map(|r| r.is_serving()).unwrap_or(false)
            && self.get("memoryd").map(|r| r.is_serving()).unwrap_or(false)
    }

    /// May agentd accept a spawn?
    ///
    /// This is the ordering rule with teeth: a unit that started before safetyd
    /// is ready cannot spawn, and the refusal names the stage.
    pub fn may_spawn(&self) -> Result<(), GateError> {
        let readiness = self.get("safetyd").unwrap_or(Readiness::Down);
        if !readiness.is_serving() {
            return Err(GateError::SafetyNotReady { readiness });
        }
        Ok(())
    }

    /// May the system perform an action with a side effect?
    pub fn may_act(&self) -> Result<(), GateError> {
        let readiness = self.get("memoryd").unwrap_or(Readiness::Down);
        if !readiness.is_serving() {
            return Err(GateError::EventLogNotReady { readiness });
        }
        Ok(())
    }

    /// May a tool be called?
    pub fn may_call_tool(&self) -> Result<(), GateError> {
        let readiness = self.get("toolbroker").unwrap_or(Readiness::Down);
        if !readiness.is_serving() {
            return Err(GateError::BrokerNotReady { readiness });
        }
        Ok(())
    }

    /// May a model be called? `Degraded` here means "no backend", which is not a
    /// refusal: planning is still allowed and the caller learns the state.
    pub fn model_state(&self) -> Readiness {
        self.get("modeld").unwrap_or(Readiness::Down)
    }

    /// Restart a service after a kill, following its declared policy.
    ///
    /// `restart=no` leaves it failed; anything else brings it back to `Starting`,
    /// which is not yet serving.
    pub fn restart(&mut self, service: &ServiceSpec) -> Readiness {
        let next = if service.restart == "no" {
            Readiness::Failed
        } else {
            Readiness::Starting
        };
        self.readiness.insert(service.name.clone(), next);
        next
    }
}

/// A boot report: what came up, in what order, and what is not serving.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BootReport {
    pub order: Vec<String>,
    pub not_serving: Vec<String>,
    pub core_usable: bool,
    pub spawn_allowed: bool,
}

pub fn report(services: &[ServiceSpec], state: &BootState) -> BootReport {
    BootReport {
        order: crate::inventory::start_order(services),
        not_serving: state
            .not_serving()
            .into_iter()
            .map(|(name, readiness)| format!("{name}:{readiness:?}"))
            .collect(),
        core_usable: state.core_usable(),
        spawn_allowed: state.may_spawn().is_ok(),
    }
}
