//! Replay and snapshots (T64).
//!
//! State replay folds the event log into a projection. Two rules make it
//! trustworthy:
//!
//! 1. **The log is verified before it is folded.** A projection built on a
//!    broken hash chain or a sequence gap is a state that never existed, so
//!    replay refuses rather than guessing.
//! 2. **A snapshot is a prefix, not a shortcut.** `snapshot + tail` must equal
//!    `full replay`; the snapshot stores the sequence, the chain hash at that
//!    sequence, and every projection field. A snapshot that forgets a field is
//!    caught by the equality check rather than by a later surprise.
//!
//! Compaction is deliberately not implemented as deletion. The snapshot records
//! that it is a compaction point; the cold log and its hash chain stay until
//! retention expires. A snapshot also carries the tombstoned digests, so a
//! restore cannot resurrect deleted content.
//!
//! Schema migration is a placeholder with a real check: a snapshot written by a
//! newer schema is refused instead of being read optimistically.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::log::{ChainBreak, EventLog, LogError};

/// Schema version of a snapshot. Bump only with a migration.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// The projection: what the log means, not what it says.
///
/// Every field is folded deterministically from the log, so two replays of the
/// same prefix produce equal projections and a snapshot can be compared to a
/// full replay by value.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Projection {
    /// Every object digest the log references.
    pub object_roots: Vec<String>,
    /// Event counts by type.
    pub event_counts: BTreeMap<String, u64>,
    /// Episodes seen, with their last event type.
    pub episodes: BTreeMap<String, String>,
    /// Budget accounts seen, with the number of charges recorded against them.
    pub budget_charges: BTreeMap<String, u64>,
    /// Capabilities referenced, with the last event type that mentioned them.
    pub capabilities: BTreeMap<String, String>,
    /// Digests that a deletion event has tombstoned. A snapshot carries these
    /// so a restore cannot bring deleted content back.
    pub tombstones: Vec<String>,
    /// The last sequence folded.
    pub last_seq: u64,
}

impl Projection {
    /// Fold one event. The only place the projection's meaning is defined.
    fn apply(&mut self, event: &nox_events::EventEnvelope) {
        *self
            .event_counts
            .entry(event.event_type.clone())
            .or_insert(0) += 1;

        if let Some(digest) = &event.payload_object_digest {
            if !self.object_roots.contains(digest) {
                self.object_roots.push(digest.clone());
            }
            if (event.event_type == "deletion.completed"
                || event.event_type == "memory.deleted")
                && !self.tombstones.contains(digest)
            {
                self.tombstones.push(digest.clone());
            }
        }
        if !event.episode_id.is_empty() {
            self.episodes
                .insert(event.episode_id.clone(), event.event_type.clone());
        }
        if let Some(account) = &event.budget_account_id {
            *self.budget_charges.entry(account.clone()).or_insert(0) += 1;
        }
        if let Some(capability) = &event.capability_ref {
            self.capabilities
                .insert(capability.clone(), event.event_type.clone());
        }
        self.last_seq = event.sequence;
    }

    pub fn is_tombstoned(&self, digest: &str) -> bool {
        self.tombstones.iter().any(|d| d == digest)
    }
}

/// A snapshot of the projection at one sequence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub seq: u64,
    /// The event hash at `seq`. A snapshot that does not match the chain is
    /// stale or forged.
    pub chain_hash: String,
    pub projection: Projection,
    pub schema_version: u32,
    pub created_at: u64,
    /// Set when the snapshot is a compaction point. The cold log is not deleted.
    pub compaction_point: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayError {
    /// The chain is broken at this sequence.
    BrokenChain(ChainBreak),
    /// The snapshot was written by a newer schema.
    SchemaTooNew { found: u32, supported: u32 },
    /// The snapshot's chain hash does not match the log at that sequence.
    StaleSnapshot { seq: u64 },
    /// The snapshot claims a sequence the log does not have.
    SnapshotBeyondLog { seq: u64, len: u64 },
    /// The log cannot be read.
    Log(String),
}

impl From<LogError> for ReplayError {
    fn from(e: LogError) -> Self {
        Self::Log(format!("{e:?}"))
    }
}

/// Full state replay: verify the chain, then fold every event.
pub fn replay(log: &EventLog) -> Result<Projection, ReplayError> {
    log.verify().map_err(ReplayError::BrokenChain)?;
    let len = log.len()?;
    let mut projection = Projection::default();
    for seq in 1..=len {
        if let Some(event) = log.get(seq)? {
            projection.apply(&event);
        }
    }
    Ok(projection)
}

/// Replay the tail of a log onto a snapshot's projection.
///
/// The snapshot is checked first: a snapshot from a newer schema, a snapshot
/// past the end of the log, or a snapshot whose chain hash disagrees with the
/// log is refused. Resuming from a stale snapshot would produce a state that
/// silently diverges.
pub fn replay_from(log: &EventLog, snapshot: &Snapshot) -> Result<Projection, ReplayError> {
    if snapshot.schema_version > SNAPSHOT_SCHEMA_VERSION {
        return Err(ReplayError::SchemaTooNew {
            found: snapshot.schema_version,
            supported: SNAPSHOT_SCHEMA_VERSION,
        });
    }
    log.verify().map_err(ReplayError::BrokenChain)?;
    let len = log.len()?;
    if snapshot.seq > len {
        return Err(ReplayError::SnapshotBeyondLog {
            seq: snapshot.seq,
            len,
        });
    }
    if snapshot.seq > 0 {
        let head = log.get(snapshot.seq)?.ok_or(ReplayError::StaleSnapshot {
            seq: snapshot.seq,
        })?;
        if head.event_hash != snapshot.chain_hash {
            return Err(ReplayError::StaleSnapshot { seq: snapshot.seq });
        }
    }

    let mut projection = snapshot.projection.clone();
    for seq in snapshot.seq + 1..=len {
        if let Some(event) = log.get(seq)? {
            projection.apply(&event);
        }
    }
    Ok(projection)
}

/// Take a snapshot of the current log state.
pub fn snapshot(log: &EventLog, now: u64) -> Result<Snapshot, ReplayError> {
    let projection = replay(log)?;
    let chain_hash = if projection.last_seq == 0 {
        nox_events::GENESIS_HASH.to_string()
    } else {
        log.get(projection.last_seq)?
            .map(|e| e.event_hash)
            .unwrap_or_else(|| nox_events::GENESIS_HASH.to_string())
    };
    Ok(Snapshot {
        seq: projection.last_seq,
        chain_hash,
        projection,
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        created_at: now,
        compaction_point: false,
    })
}

/// A snapshot at the current head, marked as a compaction point.
///
/// Compaction does not delete the log: the cold log and its hash chain stay
/// until retention expires, and a snapshot is not a way around a deletion.
pub fn compact(log: &EventLog, now: u64) -> Result<Snapshot, ReplayError> {
    let mut snapshot = snapshot(log, now)?;
    snapshot.compaction_point = true;
    Ok(snapshot)
}

/// Check that a snapshot and a full replay agree. This is the property the
/// task is about, exposed so a caller can assert it rather than trust it.
pub fn snapshot_matches_full_replay(log: &EventLog, snapshot: &Snapshot) -> bool {
    match replay(log) {
        Ok(full) => full == snapshot.projection,
        Err(_) => false,
    }
}
