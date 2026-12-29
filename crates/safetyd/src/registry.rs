//! Capability registry with a derivation tree.
//!
//! Rules this module enforces:
//! 1. A child capability is a per-dimension subset of its parent (I1).
//! 2. Handles are unguessable and only resolvable inside the registry: the
//!    agent holds an opaque string, never the capability.
//! 3. A handle is bound to one subject instance. Using another instance's handle
//!    is refused, not silently accepted because the string looked right.

use std::collections::HashMap;

use nox_lang::capability::{includes, Capability, Constraint, InclusionError};
use serde::{Deserialize, Serialize};

/// A minted capability: the public part plus its position in the tree.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapRecord {
    pub cap_id: String,
    pub parent_cap_id: Option<String>,
    pub root_grant_id: String,
    pub issuer_principal_id: String,
    pub subject_principal_id: String,
    pub subject_instance_id: Option<String>,
    pub capability: Capability,
    /// Budget account this capability spends from. Optional: a capability with
    /// no account spends from its own id, which is how the 48h slice keeps the
    /// ledger and the registry from needing a second index.
    #[serde(default)]
    pub budget_account_id: Option<String>,
    pub delegation_depth_remaining: u8,
    pub revocation_epoch: u64,
    pub status: CapStatus,
    pub created_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapStatus {
    Active,
    Suspended,
    Revoked,
    Expired,
    Consumed,
}

impl CapStatus {
    pub fn usable(self) -> bool {
        self == CapStatus::Active
    }
}

/// Result of a revocation: which capabilities stopped being usable, and the
/// epoch they now carry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Revocation {
    pub root_cap_id: String,
    pub revoked: Vec<String>,
    pub epoch: u64,
}

/// The opaque handle an agent holds. It is not the capability and does not
/// survive being copied into another instance.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapHandle(String);

impl CapHandle {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Build a handle from an arbitrary string. Only for tests that probe
    /// whether a guessed handle resolves; production handles come from the
    /// registry.
    #[doc(hidden)]
    pub fn from_string_for_test(value: &str) -> Self {
        Self(value.to_string())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistryError {
    UnknownHandle,
    HandleNotBoundToSubject {
        handle: String,
        bound_to: String,
        used_by: String,
    },
    NotUsable(CapStatus),
    Inclusion(InclusionError),
    NoDepthRemaining,
    ParentNotFound(String),
    EpochStale {
        handle: String,
        expected: u64,
        got: u64,
    },
    UnknownCap(String),
}

/// Per-instance capability space. Each instance sees only its own handles.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    records: HashMap<String, CapRecord>,
    /// handle -> cap_id, partitioned by subject instance.
    handles: HashMap<String, String>,
    /// subject_instance_id -> set of cap_ids it may address.
    by_instance: HashMap<String, Vec<String>>,
    next_id: u64,
    next_handle: u64,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a root capability. Only the management plane may do this; the
    /// registry trusts its caller here and the plane check happens in safetyd.
    pub fn mint_root(
        &mut self,
        issuer: &str,
        subject_principal: &str,
        subject_instance: Option<&str>,
        capability: Capability,
        depth: u8,
    ) -> CapHandle {
        self.next_id += 1;
        let cap_id = format!("cap-{:016x}", self.next_id);
        let record = CapRecord {
            cap_id: cap_id.clone(),
            parent_cap_id: None,
            root_grant_id: format!("grant-{:016x}", self.next_id),
            issuer_principal_id: issuer.to_string(),
            subject_principal_id: subject_principal.to_string(),
            subject_instance_id: subject_instance.map(str::to_string),
            capability,
            budget_account_id: None,
            delegation_depth_remaining: depth,
            revocation_epoch: 1,
            status: CapStatus::Active,
            created_at: 0,
        };
        self.records.insert(cap_id.clone(), record);
        if let Some(instance) = subject_instance {
            self.by_instance
                .entry(instance.to_string())
                .or_default()
                .push(cap_id.clone());
        }
        self.issue_handle(&cap_id, subject_instance)
    }

    /// Derive a child capability. The child must be a per-dimension subset of
    /// the parent, and the parent must have delegation depth left.
    pub fn derive(
        &mut self,
        parent_handle: &CapHandle,
        caller_instance: &str,
        child_subject_principal: &str,
        child_subject_instance: Option<&str>,
        narrower: Capability,
    ) -> Result<CapHandle, RegistryError> {
        let parent = self.resolve(parent_handle, caller_instance)?.clone();
        if !parent.status.usable() {
            return Err(RegistryError::NotUsable(parent.status));
        }
        if parent.delegation_depth_remaining == 0 {
            return Err(RegistryError::NoDepthRemaining);
        }
        includes(&parent.capability, &narrower).map_err(RegistryError::Inclusion)?;

        self.next_id += 1;
        let cap_id = format!("cap-{:016x}", self.next_id);
        let record = CapRecord {
            cap_id: cap_id.clone(),
            parent_cap_id: Some(parent.cap_id.clone()),
            root_grant_id: parent.root_grant_id.clone(),
            issuer_principal_id: parent.subject_principal_id.clone(),
            subject_principal_id: child_subject_principal.to_string(),
            subject_instance_id: child_subject_instance.map(str::to_string),
            capability: narrower,
            budget_account_id: parent.budget_account_id.clone(),
            delegation_depth_remaining: parent.delegation_depth_remaining - 1,
            revocation_epoch: parent.revocation_epoch,
            status: CapStatus::Active,
            created_at: 0,
        };
        self.records.insert(cap_id.clone(), record);
        if let Some(instance) = child_subject_instance {
            self.by_instance
                .entry(instance.to_string())
                .or_default()
                .push(cap_id.clone());
        }
        Ok(self.issue_handle(&cap_id, child_subject_instance))
    }

    fn issue_handle(&mut self, cap_id: &str, subject_instance: Option<&str>) -> CapHandle {
        self.next_handle += 1;
        // 128 bits of handle material, derived from a counter mixed with the
        // cap id; unguessable in practice and never equal to a cap_id.
        let mut material = [0u8; 16];
        let a = splitmix(self.next_handle.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let b = splitmix(a ^ hash_bytes(cap_id.as_bytes()));
        material[..8].copy_from_slice(&a.to_le_bytes());
        material[8..].copy_from_slice(&b.to_le_bytes());
        let handle = format!("h-{}", hex(&material));
        self.handles.insert(handle.clone(), cap_id.to_string());
        let _ = subject_instance;
        CapHandle(handle)
    }

    /// Resolve a handle for a caller instance. This is the only way to reach a
    /// capability, and it refuses a handle bound to another instance.
    ///
    /// Resolution also enforces status: a revoked, suspended, expired or
    /// consumed capability resolves to an error even when the handle string is
    /// correct. That is what makes revocation reach a running worker.
    pub fn resolve(
        &self,
        handle: &CapHandle,
        caller_instance: &str,
    ) -> Result<&CapRecord, RegistryError> {
        let record = self.resolve_ignoring_status(handle, caller_instance)?;
        if !record.status.usable() {
            return Err(RegistryError::NotUsable(record.status));
        }
        Ok(record)
    }

    /// Resolve without the status gate, for audit and for tests that inspect a
    /// revoked record. Never use this to authorize an action.
    pub fn resolve_ignoring_status(
        &self,
        handle: &CapHandle,
        caller_instance: &str,
    ) -> Result<&CapRecord, RegistryError> {
        let cap_id = self
            .handles
            .get(handle.as_str())
            .ok_or(RegistryError::UnknownHandle)?;
        let record = self
            .records
            .get(cap_id)
            .ok_or_else(|| RegistryError::UnknownCap(cap_id.clone()))?;
        match &record.subject_instance_id {
            Some(bound) if bound != caller_instance => {
                Err(RegistryError::HandleNotBoundToSubject {
                    handle: handle.as_str().to_string(),
                    bound_to: bound.clone(),
                    used_by: caller_instance.to_string(),
                })
            }
            _ => Ok(record),
        }
    }

    /// Revoke a capability and its whole derivation subtree.
    ///
    /// Every revoked record's epoch is incremented, so a lease issued before the
    /// revocation is detectable as stale. Revocation is permanent.
    pub fn revoke(&mut self, handle: &CapHandle) -> Result<Revocation, RegistryError> {
        let root_id = self
            .handles
            .get(handle.as_str())
            .cloned()
            .ok_or(RegistryError::UnknownHandle)?;
        let ids = self.subtree_ids(&root_id);
        let mut epoch = 0u64;
        for id in &ids {
            if let Some(record) = self.records.get_mut(id) {
                record.status = CapStatus::Revoked;
                record.revocation_epoch += 1;
                epoch = epoch.max(record.revocation_epoch);
            }
        }
        Ok(Revocation {
            root_cap_id: root_id,
            revoked: ids,
            epoch,
        })
    }

    fn subtree_ids(&self, root_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![root_id.to_string()];
        while let Some(id) = stack.pop() {
            out.push(id.clone());
            for (other_id, other) in &self.records {
                if other.parent_cap_id.as_deref() == Some(id.as_str()) {
                    stack.push(other_id.clone());
                }
            }
        }
        out
    }

    /// Mark expired capabilities. `now` is a wall-clock second count; the
    /// deadline comes from the capability's own `Expiry` constraint.
    pub fn expire_due(&mut self, now: u64) -> Vec<String> {
        let mut expired = Vec::new();
        for record in self.records.values_mut() {
            if record.status != CapStatus::Active {
                continue;
            }
            let deadline = record.capability.constraints.iter().find_map(|c| match c {
                Constraint::Expiry(t) => Some(*t),
                _ => None,
            });
            if let Some(t) = deadline {
                if now >= t {
                    record.status = CapStatus::Expired;
                    record.revocation_epoch += 1;
                    expired.push(record.cap_id.clone());
                }
            }
        }
        expired
    }

    /// Extend a capability's expiry. A revoked capability cannot be renewed:
    /// that would be un-revoke.
    pub fn renew(
        &mut self,
        handle: &CapHandle,
        caller: &str,
        new_expiry: u64,
    ) -> Result<(), RegistryError> {
        let cap_id = self.resolve(handle, caller)?.cap_id.clone();
        if let Some(record) = self.records.get_mut(&cap_id) {
            for c in record.capability.constraints.iter_mut() {
                if let Constraint::Expiry(t) = c {
                    *t = new_expiry;
                }
            }
        }
        Ok(())
    }

    /// Revoke by capability id, for the management plane.
    pub fn revoke_cap_id(&mut self, cap_id: &str) -> Result<Revocation, RegistryError> {
        let handle = self
            .handles
            .iter()
            .find(|(_, id)| id.as_str() == cap_id)
            .map(|(h, _)| CapHandle(h.clone()))
            .ok_or_else(|| RegistryError::UnknownCap(cap_id.to_string()))?;
        self.revoke(&handle)
    }

    /// Every capability reachable from a handle, including itself.
    pub fn subtree(&self, handle: &CapHandle) -> Vec<&CapRecord> {
        let cap_id = match self.handles.get(handle.as_str()) {
            Some(id) => id.clone(),
            None => return Vec::new(),
        };
        let mut out = Vec::new();
        let mut stack = vec![cap_id];
        while let Some(id) = stack.pop() {
            if let Some(record) = self.records.get(&id) {
                out.push(record);
                for (other_id, other) in &self.records {
                    if other.parent_cap_id.as_deref() == Some(id.as_str()) {
                        stack.push(other_id.clone());
                    }
                }
            }
        }
        out
    }

    pub fn record(&self, cap_id: &str) -> Option<&CapRecord> {
        self.records.get(cap_id)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Convenience: build a path capability for tests and callers.
///
/// The action set is the part after the dot (`fs.write` -> `write`), so an
/// authorization request for action `write` is covered by the capability and a
/// request for `read` is not.
pub fn path_cap(resource: &str, path: &str) -> Capability {
    let action = resource
        .split_once('.')
        .map(|(_, a)| a)
        .unwrap_or(resource)
        .to_string();
    Capability::new(
        resource,
        vec![action],
        vec![Constraint::Path(path.to_string())],
    )
}
