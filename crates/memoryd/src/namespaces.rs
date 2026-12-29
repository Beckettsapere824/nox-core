//! Namespaces and visibility (T61).
//!
//! Each agent has a private namespace. Reading another agent's namespace
//! requires a capability, and revoking that capability makes the read fail on
//! the next call. A worker gets a read-only slice of the task, never the whole
//! memory.
//!
//! The rule is enforced at the store boundary, not in a caller: `read` consults
//! the namespace and the grant table, so a caller that forgets to check still
//! cannot read across namespaces.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::store::ObjectHeader;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Namespace {
    pub namespace_id: String,
    pub owner_principal_id: String,
    /// The instance whose private namespace this is. `None` means a shared
    /// namespace owned by a principal.
    pub owner_instance_id: Option<String>,
    /// Whether objects here may be read by a grant at all. A private namespace
    /// with `shareable = false` cannot be granted, only used by its owner.
    pub shareable: bool,
}

/// A grant of read access from one namespace to another instance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShareGrant {
    pub grant_id: String,
    pub namespace_id: String,
    pub grantee_instance_id: String,
    /// Optional narrowing: only objects of these kinds are visible.
    pub kinds: Vec<String>,
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VisibilityError {
    UnknownNamespace(String),
    /// The reader is not the owner and holds no grant.
    NotVisible {
        namespace: String,
        reader: String,
    },
    /// The grant exists but was revoked.
    Revoked {
        namespace: String,
        reader: String,
    },
    /// The grant does not cover this object kind.
    KindNotGranted {
        namespace: String,
        kind: String,
    },
    /// The namespace is not shareable at all.
    NotShareable(String),
}

/// The namespace table and the grants over it.
#[derive(Clone, Debug, Default)]
pub struct NamespaceTable {
    namespaces: HashMap<String, Namespace>,
    grants: HashMap<String, ShareGrant>,
}

impl NamespaceTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(
        &mut self,
        namespace_id: &str,
        owner_principal: &str,
        owner_instance: Option<&str>,
        shareable: bool,
    ) -> &Namespace {
        self.namespaces.insert(
            namespace_id.to_string(),
            Namespace {
                namespace_id: namespace_id.to_string(),
                owner_principal_id: owner_principal.to_string(),
                owner_instance_id: owner_instance.map(str::to_string),
                shareable,
            },
        );
        self.namespaces.get(namespace_id).expect("just inserted")
    }

    pub fn namespace(&self, id: &str) -> Option<&Namespace> {
        self.namespaces.get(id)
    }

    /// Grant read access to a reader instance.
    pub fn share(
        &mut self,
        grant_id: &str,
        namespace_id: &str,
        grantee_instance: &str,
        kinds: Vec<String>,
    ) -> Result<&ShareGrant, VisibilityError> {
        let namespace = self
            .namespaces
            .get(namespace_id)
            .ok_or_else(|| VisibilityError::UnknownNamespace(namespace_id.to_string()))?;
        if !namespace.shareable {
            return Err(VisibilityError::NotShareable(namespace_id.to_string()));
        }
        self.grants.insert(
            grant_id.to_string(),
            ShareGrant {
                grant_id: grant_id.to_string(),
                namespace_id: namespace_id.to_string(),
                grantee_instance_id: grantee_instance.to_string(),
                kinds,
                revoked: false,
            },
        );
        Ok(self.grants.get(grant_id).expect("just inserted"))
    }

    /// Revoke a grant. The next read by the grantee fails.
    pub fn revoke(&mut self, grant_id: &str) -> bool {
        match self.grants.get_mut(grant_id) {
            Some(grant) => {
                grant.revoked = true;
                true
            }
            None => false,
        }
    }

    pub fn grant(&self, grant_id: &str) -> Option<&ShareGrant> {
        self.grants.get(grant_id)
    }

    /// Can this reader see an object of this kind in this namespace?
    ///
    /// This is the single gate every read goes through. It answers with a typed
    /// refusal so a caller cannot turn "no" into an empty result by accident.
    pub fn can_read(
        &self,
        namespace_id: &str,
        reader_instance: &str,
        kind: &str,
    ) -> Result<(), VisibilityError> {
        let namespace = self
            .namespaces
            .get(namespace_id)
            .ok_or_else(|| VisibilityError::UnknownNamespace(namespace_id.to_string()))?;

        // The owner reads its own namespace without a grant.
        if namespace.owner_instance_id.as_deref() == Some(reader_instance) {
            return Ok(());
        }

        // Otherwise a live grant is required.
        let mut saw_revoked = false;
        let mut saw_grant = false;
        for grant in self.grants.values() {
            if grant.namespace_id != namespace_id
                || grant.grantee_instance_id != reader_instance
            {
                continue;
            }
            if grant.revoked {
                saw_revoked = true;
                continue;
            }
            saw_grant = true;
            if grant.kinds.is_empty() || grant.kinds.iter().any(|k| k == kind) {
                return Ok(());
            }
        }

        if saw_revoked && !saw_grant {
            return Err(VisibilityError::Revoked {
                namespace: namespace_id.to_string(),
                reader: reader_instance.to_string(),
            });
        }
        if saw_grant {
            return Err(VisibilityError::KindNotGranted {
                namespace: namespace_id.to_string(),
                kind: kind.to_string(),
            });
        }
        Err(VisibilityError::NotVisible {
            namespace: namespace_id.to_string(),
            reader: reader_instance.to_string(),
        })
    }

    /// The objects a reader may see, given their headers.
    pub fn visible_objects<'a>(
        &self,
        reader_instance: &str,
        headers: &'a [ObjectHeader],
    ) -> Vec<&'a ObjectHeader> {
        headers
            .iter()
            .filter(|h| {
                self.can_read(&h.namespace_id, reader_instance, h.kind.as_str())
                    .is_ok()
            })
            .collect()
    }
}

/// A read-only slice of a namespace handed to a worker: only the objects of the
/// granted kinds, and never a grant that outlives the task.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaskSlice {
    pub namespace_id: String,
    pub kinds: Vec<String>,
    pub digests: Vec<String>,
}

/// Build the slice a worker is allowed to see for one task.
pub fn task_slice(
    table: &NamespaceTable,
    namespace_id: &str,
    reader_instance: &str,
    headers: &[ObjectHeader],
) -> Result<TaskSlice, VisibilityError> {
    let namespace = table
        .namespaces
        .get(namespace_id)
        .ok_or_else(|| VisibilityError::UnknownNamespace(namespace_id.to_string()))?;

    let mut digests = Vec::new();
    let mut kinds = Vec::new();
    for header in headers.iter().filter(|h| h.namespace_id == namespace_id) {
        if table
            .can_read(namespace_id, reader_instance, header.kind.as_str())
            .is_ok()
        {
            digests.push(header.digest.clone());
            if !kinds.contains(&header.kind.as_str().to_string()) {
                kinds.push(header.kind.as_str().to_string());
            }
        }
    }
    // If the worker can read nothing, that is a refusal, not an empty slice:
    // an empty slice would look like "this task has no material".
    if digests.is_empty() && namespace.owner_instance_id.as_deref() != Some(reader_instance) {
        return Err(VisibilityError::NotVisible {
            namespace: namespace_id.to_string(),
            reader: reader_instance.to_string(),
        });
    }
    Ok(TaskSlice {
        namespace_id: namespace_id.to_string(),
        kinds,
        digests,
    })
}
