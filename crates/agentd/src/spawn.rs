//! Spawning a worker with attenuated delegation (T54, I1 and I2).
//!
//! The rule this module enforces: **a spawn can only narrow**. The child's
//! capability set must be a per-dimension subset of what the parent holds, the
//! child's budget must be carved out of the parent's remaining budget, and the
//! delegation depth must decrease. A spawn that would grant authority the
//! parent does not hold is refused before any process exists.
//!
//! "Thinking cannot self-grant" is not a convention here: the only path to a
//! child is `spawn`, and `spawn` consults the parent's registry records.

use nox_core::LifecycleState;
use nox_lang::capability::{includes, Capability};
use safetyd::ledger::{BudgetVector, Ledger, LedgerError};
use safetyd::registry::{CapHandle, Registry, RegistryError};
use serde::{Deserialize, Serialize};

use crate::steps::StepLog;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpawnError {
    /// The parent does not hold this capability.
    ParentLacksCapability(String),
    /// The requested child capability is not a subset of the parent's.
    Amplification {
        capability: String,
        detail: String,
    },
    /// The parent has no delegation depth left.
    NoDelegationDepth,
    /// The parent's budget cannot cover the child's allocation.
    BudgetRefused(String),
    /// The registry refused to mint the derived capability.
    Registry(String),
    /// The spawn step was already run; the recorded result is returned instead.
    AlreadySpawned { child_instance: String },
    StepFailed(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpawnRequest {
    pub child_instance: String,
    pub child_principal: String,
    pub program_digest: String,
    /// One entry per capability the child should receive. Each is checked
    /// against the parent's corresponding record.
    pub capabilities: Vec<Capability>,
    /// Budget carved out of the parent's account.
    pub budget: BudgetVector,
    /// Budget account the child spends from.
    pub budget_account: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpawnResult {
    pub child_instance: String,
    pub child_handles: Vec<String>,
    pub granted_budget: BudgetVector,
    pub depth_remaining: u8,
}

/// The delegation gate. Holds the registry, the ledger and the step log, so a
/// spawn is authorized, budgeted and recorded in one place.
pub struct Spawner<'a> {
    pub registry: &'a mut Registry,
    pub ledger: &'a mut Ledger,
    pub steps: &'a mut StepLog,
}

impl<'a> Spawner<'a> {
    /// Spawn a child under `parent_handle`.
    ///
    /// `parent_instance` is the caller; it must be the instance the parent
    /// handle is bound to, so one instance cannot spend another's authority.
    pub fn spawn(
        &mut self,
        parent_handle: &CapHandle,
        parent_instance: &str,
        request: &SpawnRequest,
    ) -> Result<SpawnResult, SpawnError> {
        let step_id = format!("spawn:{}", request.child_instance);
        let key = format!("spawn-key:{}", request.child_instance);

        // Idempotency first: a retried spawn returns the first result and does
        // not create a second child or a second budget hold.
        match self
            .steps
            .begin(&step_id, &key)
            .map_err(|e| SpawnError::StepFailed(format!("{e:?}")))?
        {
            crate::steps::Begin::Fresh => {}
            crate::steps::Begin::AlreadyDone { .. } => {
                return Err(SpawnError::AlreadySpawned {
                    child_instance: request.child_instance.clone(),
                })
            }
            crate::steps::Begin::NeedsReconcile => {
                return Err(SpawnError::StepFailed(
                    "a previous spawn attempt is unreconciled".to_string(),
                ))
            }
        }

        // The parent must actually hold the handle it is delegating from.
        let parent = self
            .registry
            .resolve(parent_handle, parent_instance)
            .map_err(|e| match e {
                RegistryError::NotUsable(_)
                | RegistryError::UnknownHandle
                | RegistryError::HandleNotBoundToSubject { .. } => {
                    SpawnError::ParentLacksCapability(format!("{e:?}"))
                }
                other => SpawnError::Registry(format!("{other:?}")),
            })?
            .clone();

        if parent.delegation_depth_remaining == 0 {
            let _ = self.steps.fail(&step_id);
            return Err(SpawnError::NoDelegationDepth);
        }

        // Every requested capability must be a subset of the parent's.
        for requested in &request.capabilities {
            includes(&parent.capability, requested).map_err(|e| {
                let _ = self.steps.fail(&step_id);
                SpawnError::Amplification {
                    capability: requested.resource.clone(),
                    detail: e.witness(),
                }
            })?;
        }

        // The budget must come out of the parent's account, not appear.
        let parent_account = parent
            .budget_account_id
            .clone()
            .unwrap_or_else(|| parent.cap_id.clone());
        let reservation = match self
            .ledger
            .reserve(&parent_account, request.budget, &key)
        {
            Ok(r) => r,
            Err(LedgerError::BudgetExceeded { dimension, .. }) => {
                let _ = self.steps.fail(&step_id);
                return Err(SpawnError::BudgetRefused(format!(
                    "parent budget exhausted on {dimension}"
                )));
            }
            Err(e) => {
                let _ = self.steps.fail(&step_id);
                return Err(SpawnError::BudgetRefused(format!("{e:?}")));
            }
        };

        // Mint the child capabilities. The first requested capability defines
        // the child's authority; further ones are derived in turn.
        let mut child_handles = Vec::new();
        let mut handle = parent_handle.clone();
        for requested in &request.capabilities {
            match self.registry.derive(
                &handle,
                parent_instance,
                &request.child_principal,
                Some(&request.child_instance),
                requested.clone(),
            ) {
                Ok(child) => {
                    child_handles.push(child.as_str().to_string());
                    handle = child;
                }
                Err(e) => {
                    // Roll the budget back so a refused spawn costs nothing.
                    let _ = self.ledger.release(&reservation.reservation_id, "spawn refused");
                    let _ = self.steps.fail(&step_id);
                    return Err(SpawnError::Registry(format!("{e:?}")));
                }
            }
        }

        let outcome = format!(
            "sha256:spawn:{}:{}",
            request.child_instance,
            child_handles.len()
        );
        let _ = self.steps.complete(&step_id, &outcome);

        Ok(SpawnResult {
            child_instance: request.child_instance.clone(),
            child_handles,
            granted_budget: request.budget,
            depth_remaining: parent.delegation_depth_remaining - 1,
        })
    }
}

/// The default topology's child state after a successful spawn. Kept here so a
/// caller cannot invent a state other than Admitted for a fresh worker.
pub fn initial_child_state() -> LifecycleState {
    LifecycleState::Created
}
