//! Deletion tombstones, propagation and proof (T65).
//!
//! The order is the point, and it is not negotiable:
//!
//! 1. **Tombstone first.** The tombstone is committed before anything is
//!    physically removed, so from that moment every read path — search,
//!    context compile, export — treats the content as gone. A purge that ran
//!    before the tombstone would leave a window in which a live index still
//!    served the content.
//! 2. **Then purge.** Bytes, headers, graph edges and index terms are removed.
//! 3. **Then prove.** The proof records the scope, the tombstone sequence, the
//!    storage surfaces cleaned, the backup deadline, and the exceptions that
//!    cannot be reclaimed. It is a `deletion_proof` object whose digest is
//!    computable from its own content, so verification is a rehash rather than
//!    a signature of trust.
//!
//! An exception is never silently dropped. "Deleted" with a hidden exception is
//! a false claim, so `DeletionProof::is_clean` distinguishes "nothing left" from
//! "nothing left except what I am telling you about".
//!
//! Export is here too because it is the surface that would otherwise leak a
//! deleted object: an export taken after a tombstone must not contain the
//! bytes, and the export manifest records what was withheld.

use serde::{Deserialize, Serialize};

use crate::index::TextIndex;
use crate::log::{EventLog, LogError};
use crate::store::{digest_of, header_for, ObjectKind, ObjectStore, StoreError};

/// What a deletion covers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeletionScope {
    pub scope_id: String,
    /// Namespace to delete, when the deletion is workspace-scoped.
    pub namespace_id: Option<String>,
    /// Specific digests, when the deletion is object-scoped.
    pub digests: Vec<String>,
    pub requested_by: String,
    pub reason: String,
}

impl DeletionScope {
    /// Every digest in the scope, resolved against the store at request time.
    pub fn resolve(&self, store: &ObjectStore) -> Vec<String> {
        let mut out: Vec<String> = self.digests.clone();
        if let Some(namespace) = &self.namespace_id {
            for header in store.headers_in_namespace(namespace) {
                if !out.contains(&header.digest) {
                    out.push(header.digest);
                }
            }
        }
        out.sort();
        out
    }
}

/// A tombstone: the committed fact that these digests are deleted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Tombstone {
    pub tombstone_id: String,
    pub digests: Vec<String>,
    pub namespace_id: Option<String>,
    /// The namespaces the deleted digests lived in. Recorded because after the
    /// purge the store can no longer answer that, and an export scoped to a
    /// namespace still has to know which deletions fall inside it.
    pub namespaces: Vec<String>,
    pub requested_by: String,
    pub sequence: u64,
    pub committed_at: u64,
}

/// An exception that cannot be reclaimed, stated explicitly.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeletionException {
    pub surface: String,
    pub reason: String,
    /// When the copy is expected to expire, if it will.
    pub expires_at: Option<u64>,
}

/// The proof handed back after a deletion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeletionProof {
    pub proof_id: String,
    pub scope_id: String,
    pub tombstone_id: String,
    pub tombstone_sequence: u64,
    pub digests: Vec<String>,
    /// The storage surfaces that were cleaned.
    pub cleaned: Vec<String>,
    /// What could not be cleaned, and why.
    pub exceptions: Vec<DeletionException>,
    /// The verification scan's finding: digests still reachable after the
    /// purge. Empty is the only acceptable value for a completed deletion.
    pub residual: Vec<String>,
    pub completed_at: u64,
}

impl DeletionProof {
    /// True when nothing residual was found and no exception remains.
    pub fn is_clean(&self) -> bool {
        self.residual.is_empty() && self.exceptions.is_empty()
    }

    /// True when nothing residual was found, regardless of declared exceptions.
    pub fn has_no_residual(&self) -> bool {
        self.residual.is_empty()
    }

    /// The digest of the proof body. Verification rehashes the same body, so a
    /// proof whose numbers were edited no longer matches.
    pub fn digest(&self) -> String {
        let body = serde_json::to_vec(self).unwrap_or_default();
        digest_of(&body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeletionError {
    /// The scope resolved to nothing: deleting nothing is a mistake, not a
    /// success.
    EmptyScope(String),
    /// A read path still served a tombstoned digest.
    TombstoneIneffective { digest: String },
    /// The index still pointed at a tombstoned digest.
    IndexResidual { digest: String },
    /// The export still contained a tombstoned digest.
    ExportResidual { digest: String },
    Store(String),
    Log(String),
}

impl From<StoreError> for DeletionError {
    fn from(e: StoreError) -> Self {
        Self::Store(format!("{e:?}"))
    }
}

impl From<LogError> for DeletionError {
    fn from(e: LogError) -> Self {
        Self::Log(format!("{e:?}"))
    }
}

/// The tombstone table. Every read path consults it.
#[derive(Clone, Debug, Default)]
pub struct Tombstones {
    tombstones: Vec<Tombstone>,
}

impl Tombstones {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn all(&self) -> &[Tombstone] {
        &self.tombstones
    }

    pub fn is_deleted(&self, digest: &str) -> bool {
        self.tombstones
            .iter()
            .any(|t| t.digests.iter().any(|d| d == digest))
    }

    pub fn digests(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .tombstones
            .iter()
            .flat_map(|t| t.digests.iter().cloned())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Tombstoned digests that fall inside a scope.
    ///
    /// This is needed because a purged object is no longer resolvable from the
    /// store: the tombstone is the only remaining record that it was in scope,
    /// and an export must withhold it rather than silently omit it.
    pub fn digests_in_scope(&self, scope: &DeletionScope) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for tombstone in &self.tombstones {
            let namespace_matches = match &scope.namespace_id {
                Some(requested) => tombstone.namespaces.iter().any(|n| n == requested),
                None => true,
            };
            for digest in &tombstone.digests {
                let wanted = namespace_matches
                    || scope.digests.iter().any(|d| d == digest);
                if wanted && !out.contains(digest) {
                    out.push(digest.clone());
                }
            }
        }
        out.sort();
        out
    }

    /// Commit a tombstone for a scope and write the event. This happens before
    /// any physical removal.
    pub fn commit(
        &mut self,
        scope: &DeletionScope,
        digests: Vec<String>,
        namespaces: Vec<String>,
        log: &mut EventLog,
        now: u64,
    ) -> Result<Tombstone, DeletionError> {
        if digests.is_empty() {
            return Err(DeletionError::EmptyScope(scope.scope_id.clone()));
        }
        let mut event = crate::log::simple_event(
            &format!("evt-tombstone-{}", scope.scope_id),
            nox_events::EventType::DeletionRequested,
        );
        event.namespace_id = scope.namespace_id.clone().unwrap_or_default();
        event.actor_principal_id = scope.requested_by.clone();
        let sequence = log.append(event, now)?;
        let tombstone = Tombstone {
            tombstone_id: format!("tomb-{}", scope.scope_id),
            digests,
            namespace_id: scope.namespace_id.clone(),
            namespaces,
            requested_by: scope.requested_by.clone(),
            sequence,
            committed_at: now,
        };
        self.tombstones.push(tombstone.clone());
        Ok(tombstone)
    }
}

/// A portable export package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportPackage {
    pub export_id: String,
    pub requested_by: String,
    /// Objects included, by digest.
    pub objects: Vec<String>,
    /// Objects withheld because they are tombstoned.
    pub withheld: Vec<String>,
    pub created_at: u64,
}

/// Run a deletion: tombstone, purge, verify, prove.
///
/// `backup_deadline` is recorded as an exception only when the caller says a
/// backup copy will outlive the purge. A caller that has none passes `None` and
/// gets a clean proof.
pub fn delete(
    scope: &DeletionScope,
    store: &mut ObjectStore,
    index: &mut TextIndex,
    tombstones: &mut Tombstones,
    log: &mut EventLog,
    now: u64,
    backup_deadline: Option<u64>,
) -> Result<DeletionProof, DeletionError> {
    // Resolve before the tombstone so the scope is the one that existed when
    // the request was made. The namespaces are recorded with the tombstone
    // because the purge removes the headers that would answer that later.
    let digests = scope.resolve(store);
    if digests.is_empty() {
        return Err(DeletionError::EmptyScope(scope.scope_id.clone()));
    }
    let mut namespaces: Vec<String> = Vec::new();
    for digest in &digests {
        if let Some(header) = store.header(digest) {
            if !namespaces.contains(&header.namespace_id) {
                namespaces.push(header.namespace_id.clone());
            }
        }
    }
    if let Some(namespace) = &scope.namespace_id {
        if !namespaces.contains(namespace) {
            namespaces.push(namespace.clone());
        }
    }

    // 1. Tombstone first: every read path now treats the content as gone.
    let tombstone = tombstones.commit(scope, digests.clone(), namespaces, log, now)?;

    // 2. Purge the storage surfaces.
    let mut cleaned = Vec::new();
    for digest in &digests {
        if store.purge(digest)? {
            cleaned.push(format!("object:{digest}"));
        }
        if index.remove(digest) {
            cleaned.push(format!("index:{digest}"));
        }
    }
    if let Some(namespace) = &scope.namespace_id {
        cleaned.push(format!("namespace:{namespace}"));
    }

    // 3. Verify: nothing in the scope may still be reachable.
    let mut residual = Vec::new();
    for digest in &digests {
        if store.header(digest).is_some() {
            residual.push(digest.clone());
        }
        if index.contains(digest) {
            residual.push(digest.clone());
        }
    }
    if !residual.is_empty() {
        return Err(DeletionError::IndexResidual {
            digest: residual[0].clone(),
        });
    }

    let mut exceptions = Vec::new();
    if let Some(deadline) = backup_deadline {
        exceptions.push(DeletionException {
            surface: "backup".to_string(),
            reason: "backup copy expires at the recorded deadline".to_string(),
            expires_at: Some(deadline),
        });
    }

    let proof = DeletionProof {
        proof_id: format!("proof-{}", scope.scope_id),
        scope_id: scope.scope_id.clone(),
        tombstone_id: tombstone.tombstone_id.clone(),
        tombstone_sequence: tombstone.sequence,
        digests: digests.clone(),
        cleaned,
        exceptions,
        residual,
        completed_at: now,
    };

    // 4. Record the completion event and store the proof as an object.
    let mut event = crate::log::simple_event(
        &format!("evt-deleted-{}", scope.scope_id),
        nox_events::EventType::DeletionCompleted,
    );
    event.namespace_id = scope.namespace_id.clone().unwrap_or_default();
    event.actor_principal_id = scope.requested_by.clone();
    log.append(event, now)?;

    let proof_bytes = serde_json::to_vec(&proof).map_err(|e| StoreError::Io(e.to_string()))?;
    store.put(
        &proof_bytes,
        header_for(ObjectKind::DeletionProof, "ns-system", "p-safety", now),
    )?;

    Ok(proof)
}

/// Export a set of objects, withholding anything tombstoned.
///
/// The export consults the tombstone table rather than the store alone: an
/// object whose bytes survive in a backup must still be withheld.
pub fn export(
    export_id: &str,
    requested_by: &str,
    scope: &DeletionScope,
    store: &ObjectStore,
    tombstones: &Tombstones,
    now: u64,
) -> Result<ExportPackage, DeletionError> {
    let digests = scope.resolve(store);
    let mut objects = Vec::new();
    let mut withheld = tombstones.digests_in_scope(scope);
    for digest in digests {
        if tombstones.is_deleted(&digest) {
            if !withheld.contains(&digest) {
                withheld.push(digest);
            }
        } else {
            objects.push(digest);
        }
    }
    withheld.sort();
    Ok(ExportPackage {
        export_id: export_id.to_string(),
        requested_by: requested_by.to_string(),
        objects,
        withheld,
        created_at: now,
    })
}

/// Verify a proof: the digests are gone, and the proof's own body hashes to the
/// digest it claims.
pub fn verify_proof(
    proof: &DeletionProof,
    store: &ObjectStore,
    index: &TextIndex,
    claimed_digest: &str,
) -> Result<(), DeletionError> {
    if proof.digest() != claimed_digest {
        return Err(DeletionError::Store(format!(
            "proof body does not hash to {claimed_digest}"
        )));
    }
    for digest in &proof.digests {
        if store.header(digest).is_some() {
            return Err(DeletionError::TombstoneIneffective {
                digest: digest.clone(),
            });
        }
        if index.contains(digest) {
            return Err(DeletionError::IndexResidual {
                digest: digest.clone(),
            });
        }
    }
    Ok(())
}
