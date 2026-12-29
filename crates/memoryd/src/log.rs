//! memoryd: the durable event log on SQLite WAL (T59).
//!
//! The log is the truth. Three properties this module enforces:
//!
//! 1. **Single writer, serialized sequence and hash chain.** Every append takes
//!    the write lock, reads the head, and writes the next link in one
//!    transaction, so two writers cannot fork the chain.
//! 2. **A kill cannot leave a half-written event.** The append is one
//!    transaction with `synchronous=FULL`; after a crash the chain either has
//!    the event or does not, and verification catches a row whose stored hash
//!    does not match its content.
//! 3. **Tampering is located, not merely detected.** Verification returns the
//!    sequence number of the first broken link.
//!
//! This is the local, single-machine answer. It is not a multi-writer
//! consistency story, and the code says so rather than implying otherwise.

use std::path::Path;

use nox_events::{EventEnvelope, EventType, GENESIS_HASH};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

/// Schema version of the on-disk log. Bump only with a migration.
pub const LOG_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogError {
    Sqlite(String),
    /// The stored hash of a row does not match its content.
    HashMismatch {
        seq: u64,
        stored: String,
        computed: String,
    },
    /// The previous-link pointer of a row does not match the head it claims.
    BrokenLink {
        seq: u64,
        stored: String,
        expected: String,
    },
    /// A gap in the sequence.
    SequenceGap {
        expected: u64,
        got: u64,
    },
    /// The database was written by a newer schema.
    SchemaTooNew {
        found: u32,
        supported: u32,
    },
}

impl From<rusqlite::Error> for LogError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e.to_string())
    }
}

/// Where a verification found the first break.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChainBreak {
    pub seq: u64,
    pub kind: String,
    pub detail: String,
}

/// The event log.
pub struct EventLog {
    conn: Connection,
}

impl EventLog {
    /// Open (or create) a log at `path`. `:memory:` works for tests.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LogError> {
        let conn = Connection::open(path)?;
        Self::configure(&conn)?;
        Self::migrate(&conn)?;
        Ok(Self { conn })
    }

    fn configure(conn: &Connection) -> Result<(), LogError> {
        // WAL lets a reader see a consistent snapshot while the writer appends.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // FULL: a committed event survives a crash. The log is the truth, so it
        // does not trade durability for speed.
        conn.pragma_update(None, "synchronous", "FULL")?;
        // Foreign keys are off: this table has no relations, and leaving it off
        // avoids surprising behaviour when a future table is added.
        conn.pragma_update(None, "foreign_keys", "OFF")?;
        Ok(())
    }

    fn migrate(conn: &Connection) -> Result<(), LogError> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                recorded_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checkpoints (
                seq INTEGER PRIMARY KEY,
                hash TEXT NOT NULL,
                object_count INTEGER NOT NULL,
                schema_version INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            "#,
        )?;
        let found: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match found {
            Some(v) => {
                let found: u32 = v.parse().unwrap_or(0);
                if found > LOG_SCHEMA_VERSION {
                    return Err(LogError::SchemaTooNew {
                        found,
                        supported: LOG_SCHEMA_VERSION,
                    });
                }
            }
            None => {
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)",
                    params![LOG_SCHEMA_VERSION.to_string()],
                )?;
            }
        }
        Ok(())
    }

    /// The head of the chain: the last sequence and hash.
    pub fn head(&self) -> Result<(u64, String), LogError> {
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row
            .map(|(seq, hash)| (seq as u64, hash))
            .unwrap_or((0, GENESIS_HASH.to_string())))
    }

    pub fn len(&self) -> Result<u64, LogError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
        Ok(count as u64)
    }

    pub fn is_empty(&self) -> Result<bool, LogError> {
        Ok(self.len()? == 0)
    }

    /// Append one event. Returns its sequence number.
    ///
    /// The sequence and the previous link are computed inside the same
    /// transaction as the insert, so a concurrent writer cannot interleave.
    pub fn append(&mut self, mut event: EventEnvelope, now: u64) -> Result<u64, LogError> {
        let tx = self.conn.transaction()?;
        let (last_seq, prev_hash): (u64, String) = tx
            .query_row(
                "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)),
            )
            .optional()?
            .map(|(seq, hash)| (seq as u64, hash))
            .unwrap_or((0, GENESIS_HASH.to_string()));

        let seq = last_seq + 1;
        event.sequence = seq;
        event.prev_event_hash = prev_hash;
        event.event_hash = event.compute_hash();

        tx.execute(
            "INSERT INTO events (seq, event_id, event_type, payload, prev_hash, event_hash, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                seq as i64,
                event.event_id,
                event.event_type,
                serde_json::to_string(&event).map_err(|e| LogError::Sqlite(e.to_string()))?,
                event.prev_event_hash,
                event.event_hash,
                now as i64,
            ],
        )?;
        tx.commit()?;
        Ok(seq)
    }

    /// Read one event by sequence.
    pub fn get(&self, seq: u64) -> Result<Option<EventEnvelope>, LogError> {
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload FROM events WHERE seq = ?1",
                params![seq as i64],
                |row| row.get(0),
            )
            .optional()?;
        match payload {
            Some(text) => serde_json::from_str(&text)
                .map(Some)
                .map_err(|e| LogError::Sqlite(e.to_string())),
            None => Ok(None),
        }
    }

    /// Read a range, in sequence order.
    pub fn range(&self, from: u64, to: u64) -> Result<Vec<EventEnvelope>, LogError> {
        let mut stmt = self.conn.prepare(
            "SELECT payload FROM events WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![from as i64, to as i64], |row| {
            let text: String = row.get(0)?;
            Ok(text)
        })?;
        let mut out = Vec::new();
        for row in rows {
            let text = row?;
            out.push(serde_json::from_str(&text).map_err(|e| LogError::Sqlite(e.to_string()))?);
        }
        Ok(out)
    }

    /// Verify the whole chain and locate the first break.
    pub fn verify(&self) -> Result<(), ChainBreak> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, payload, prev_hash, event_hash FROM events ORDER BY seq ASC")
            .map_err(|e| ChainBreak {
                seq: 0,
                kind: "sqlite".to_string(),
                detail: e.to_string(),
            })?;
        let rows = stmt
            .query_map([], |row| {
                let seq: i64 = row.get(0)?;
                let payload: String = row.get(1)?;
                let prev: String = row.get(2)?;
                let hash: String = row.get(3)?;
                Ok((seq as u64, payload, prev, hash))
            })
            .map_err(|e| ChainBreak {
                seq: 0,
                kind: "sqlite".to_string(),
                detail: e.to_string(),
            })?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_seq = 1u64;
        for row in rows {
            let (seq, payload, prev, hash) = match row {
                Ok(r) => r,
                Err(e) => {
                    return Err(ChainBreak {
                        seq: expected_seq,
                        kind: "sqlite".to_string(),
                        detail: e.to_string(),
                    })
                }
            };
            if seq != expected_seq {
                return Err(ChainBreak {
                    seq: expected_seq,
                    kind: "sequence_gap".to_string(),
                    detail: format!("expected seq {expected_seq}, found {seq}"),
                });
            }
            if prev != expected_prev {
                return Err(ChainBreak {
                    seq,
                    kind: "broken_link".to_string(),
                    detail: format!("stored prev {prev}, expected {expected_prev}"),
                });
            }
            let event: EventEnvelope = match serde_json::from_str(&payload) {
                Ok(e) => e,
                Err(e) => {
                    return Err(ChainBreak {
                        seq,
                        kind: "unparsable".to_string(),
                        detail: e.to_string(),
                    })
                }
            };
            let computed = event.compute_hash();
            if computed != hash {
                return Err(ChainBreak {
                    seq,
                    kind: "hash_mismatch".to_string(),
                    detail: format!("stored {hash}, computed {computed}"),
                });
            }
            expected_prev = hash;
            expected_seq = seq + 1;
        }
        Ok(())
    }

    /// Write a checkpoint at the current head.
    pub fn checkpoint(&mut self, now: u64) -> Result<Checkpoint, LogError> {
        let (seq, hash) = self.head()?;
        let count = self.len()?;
        self.conn.execute(
            "INSERT OR REPLACE INTO checkpoints (seq, hash, object_count, schema_version, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![seq as i64, hash, count as i64, LOG_SCHEMA_VERSION, now as i64],
        )?;
        Ok(Checkpoint {
            seq,
            hash,
            object_count: count,
            schema_version: LOG_SCHEMA_VERSION,
            created_at: now,
        })
    }

    /// The newest checkpoint, if any.
    pub fn latest_checkpoint(&self) -> Result<Option<Checkpoint>, LogError> {
        let row: Option<(i64, String, i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT seq, hash, object_count, schema_version, created_at
                 FROM checkpoints ORDER BY seq DESC LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.map(|(seq, hash, count, version, created)| Checkpoint {
            seq: seq as u64,
            hash,
            object_count: count as u64,
            schema_version: version as u32,
            created_at: created as u64,
        }))
    }

    /// Verify from a checkpoint forward, not from genesis. A checkpoint that
    /// does not match the row it claims to summarise is itself a break.
    pub fn verify_from(&self, checkpoint: &Checkpoint) -> Result<(), ChainBreak> {
        if checkpoint.seq > 0 {
            match self.get(checkpoint.seq).map_err(|e| ChainBreak {
                seq: checkpoint.seq,
                kind: "sqlite".to_string(),
                detail: format!("{e:?}"),
            })? {
                Some(event) if event.event_hash == checkpoint.hash => {}
                Some(event) => {
                    return Err(ChainBreak {
                        seq: checkpoint.seq,
                        kind: "checkpoint_mismatch".to_string(),
                        detail: format!(
                            "checkpoint hash {}, stored {}",
                            checkpoint.hash, event.event_hash
                        ),
                    })
                }
                None => {
                    return Err(ChainBreak {
                        seq: checkpoint.seq,
                        kind: "checkpoint_missing".to_string(),
                        detail: "checkpoint names a sequence that does not exist".to_string(),
                    })
                }
            }
        }
        let events = self
            .range(checkpoint.seq + 1, u64::MAX)
            .map_err(|e| ChainBreak {
                seq: checkpoint.seq + 1,
                kind: "sqlite".to_string(),
                detail: format!("{e:?}"),
            })?;
        let mut prev = checkpoint.hash.clone();
        for event in events {
            if event.prev_event_hash != prev {
                return Err(ChainBreak {
                    seq: event.sequence,
                    kind: "broken_link".to_string(),
                    detail: format!("stored prev {}, expected {prev}", event.prev_event_hash),
                });
            }
            let computed = event.compute_hash();
            if computed != event.event_hash {
                return Err(ChainBreak {
                    seq: event.sequence,
                    kind: "hash_mismatch".to_string(),
                    detail: format!("stored {}, computed {computed}", event.event_hash),
                });
            }
            prev = event.event_hash;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub seq: u64,
    pub hash: String,
    pub object_count: u64,
    pub schema_version: u32,
    pub created_at: u64,
}

/// Build a minimal event for a test or a caller that has no richer payload.
pub fn simple_event(event_id: &str, event_type: EventType) -> EventEnvelope {
    nox_events::EventBuilder::new(event_id, event_type).build()
}
