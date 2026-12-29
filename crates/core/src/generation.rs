//! Generation rollback for the system, not just for packages (T86).
//!
//! A system generation is the kernel, the units, the daemons and the policy
//! engine. It rolls back differently from a package generation: the state
//! directory must survive, the event log must stay readable, and the previous
//! generation must still be bootable.
//!
//! The rule this module enforces: **a generation is promoted only after its
//! health check passes, and a failed promotion rolls back to the last known-good
//! generation with the state untouched.** The event log is not part of the
//! generation, so a rollback never rewrites history; it only changes which
//! binaries read it.
//!
//! A rollback is recorded. "It went back" without a record is indistinguishable
//! from "it never changed", and the audit needs the difference.

use serde::{Deserialize, Serialize};

/// One system generation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SystemGeneration {
    pub generation_id: String,
    /// The digest of the service inventory this generation runs.
    pub inventory_fingerprint: String,
    /// The kernel and initrd digests, when this is a bootable generation.
    pub kernel: Option<String>,
    pub initrd: Option<String>,
    pub created_at: u64,
    /// Whether this generation has ever passed a health check.
    pub known_good: bool,
}

/// The generation history.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Generations {
    /// Oldest first.
    pub all: Vec<SystemGeneration>,
    pub active: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PromotionError {
    /// The generation is not in the history.
    UnknownGeneration(String),
    /// The health check did not pass.
    HealthFailed { generation: String, reason: String },
    /// The inventory fingerprint does not match the running one, so promoting
    /// this generation would change the service list silently.
    InventoryDrift { expected: String, found: String },
    /// There is no known-good generation to fall back to.
    NoFallback,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromotionRecord {
    pub generation: String,
    pub promoted: bool,
    pub reason: String,
    /// The generation active after this decision.
    pub active_after: String,
}

impl Generations {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a generation. It is not active and not known-good until promoted.
    pub fn add(&mut self, generation: SystemGeneration) {
        self.all.push(generation);
    }

    pub fn get(&self, generation_id: &str) -> Option<&SystemGeneration> {
        self.all.iter().find(|g| g.generation_id == generation_id)
    }

    pub fn active(&self) -> Option<&SystemGeneration> {
        self.active.as_deref().and_then(|id| self.get(id))
    }

    /// The most recent generation that passed a health check.
    pub fn last_known_good(&self) -> Option<&SystemGeneration> {
        self.all.iter().rev().find(|g| g.known_good)
    }

    /// Promote a generation after its health check passed.
    ///
    /// The inventory check is deliberate: a generation built from a different
    /// service list is a different system, and promoting it without saying so is
    /// the drift this whole phase is written against.
    pub fn promote(
        &mut self,
        generation_id: &str,
        expected_fingerprint: &str,
        health_passed: bool,
        now: u64,
    ) -> Result<PromotionRecord, PromotionError> {
        let generation = self
            .get(generation_id)
            .cloned()
            .ok_or_else(|| PromotionError::UnknownGeneration(generation_id.to_string()))?;

        if generation.inventory_fingerprint != expected_fingerprint {
            return Err(PromotionError::InventoryDrift {
                expected: expected_fingerprint.to_string(),
                found: generation.inventory_fingerprint,
            });
        }
        if !health_passed {
            let fallback = self
                .last_known_good()
                .map(|g| g.generation_id.clone())
                .ok_or(PromotionError::NoFallback)?;
            self.active = Some(fallback.clone());
            return Ok(PromotionRecord {
                generation: generation_id.to_string(),
                promoted: false,
                reason: format!("health check failed at {now}; rolled back to {fallback}"),
                active_after: fallback,
            });
        }

        if let Some(entry) = self.all.iter_mut().find(|g| g.generation_id == generation_id) {
            entry.known_good = true;
        }
        self.active = Some(generation_id.to_string());
        Ok(PromotionRecord {
            generation: generation_id.to_string(),
            promoted: true,
            reason: format!("health check passed at {now}"),
            active_after: generation_id.to_string(),
        })
    }

    /// Roll back to the last known-good generation that is not the active one.
    pub fn rollback(&mut self, now: u64) -> Result<PromotionRecord, PromotionError> {
        let active = self.active.clone();
        let fallback = self
            .all
            .iter()
            .rev()
            .find(|g| g.known_good && Some(&g.generation_id) != active.as_ref())
            .map(|g| g.generation_id.clone())
            .ok_or(PromotionError::NoFallback)?;
        self.active = Some(fallback.clone());
        Ok(PromotionRecord {
            generation: active.unwrap_or_default(),
            promoted: false,
            reason: format!("manual rollback at {now}"),
            active_after: fallback,
        })
    }

    /// True when the active generation is known-good.
    pub fn active_is_known_good(&self) -> bool {
        self.active().map(|g| g.known_good).unwrap_or(false)
    }
}
