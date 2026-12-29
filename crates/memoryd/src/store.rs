//! Content-addressed object store (T60).
//!
//! The digest is the identity. Three properties this module makes true:
//!
//! 1. **Same content deduplicates.** Writing the same bytes twice stores one
//!    object and returns one digest.
//! 2. **A digest cannot lie about its content.** Reading an object verifies the
//!    digest against the bytes, so a store that was corrupted on disk is caught
//!    on read rather than trusted.
//! 3. **Writes are atomic.** Bytes go to a temporary file, are fsynced, and are
//!    renamed into place, so a crash leaves either the whole object or nothing.
//!    A half-written object would be indistinguishable from a corrupted one.
//!
//! Graph edges are a projection over events, not a second source of truth, so
//! this module stores them but does not invent them.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Object kinds from design/04 §5.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Claim,
    Evidence,
    Spec,
    Artifact,
    Snapshot,
    Summary,
    ContextBundle,
    EpisodeRecord,
    EvalReport,
    ConsentReceipt,
    DeletionProof,
}

impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Evidence => "evidence",
            Self::Spec => "spec",
            Self::Artifact => "artifact",
            Self::Snapshot => "snapshot",
            Self::Summary => "summary",
            Self::ContextBundle => "context_bundle",
            Self::EpisodeRecord => "episode_record",
            Self::EvalReport => "eval_report",
            Self::ConsentReceipt => "consent_receipt",
            Self::DeletionProof => "deletion_proof",
        }
    }
}

/// Edge types from design/04 §5.3.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Supports,
    Refutes,
    Supersedes,
    DerivedFrom,
    Cites,
    ProducedBy,
    UsedInput,
    CorrectedBy,
    EvaluatedBy,
    SharedWith,
    DeletedBy,
    ExportedTo,
}

impl EdgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supports => "supports",
            Self::Refutes => "refutes",
            Self::Supersedes => "supersedes",
            Self::DerivedFrom => "derived_from",
            Self::Cites => "cites",
            Self::ProducedBy => "produced_by",
            Self::UsedInput => "used_input",
            Self::CorrectedBy => "corrected_by",
            Self::EvaluatedBy => "evaluated_by",
            Self::SharedWith => "shared_with",
            Self::DeletedBy => "deleted_by",
            Self::ExportedTo => "exported_to",
        }
    }
}

/// The object header. Field names are the object ABI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjectHeader {
    pub digest: String,
    pub kind: ObjectKind,
    pub schema_version: u32,
    pub tenant_id: String,
    pub namespace_id: String,
    pub owner_principal_id: String,
    pub created_by: String,
    pub created_at: u64,
    pub parents: Vec<String>,
    pub derived_from: Vec<String>,
    pub taint: Vec<String>,
    pub retention_class: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreError {
    Io(String),
    /// The bytes do not hash to the digest they were filed under.
    DigestMismatch {
        expected: String,
        computed: String,
    },
    UnknownObject(String),
    /// The edge would point at an object that is not in the store.
    MissingEndpoint {
        edge: String,
        missing: String,
    },
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// A content-addressed store on the filesystem.
pub struct ObjectStore {
    root: PathBuf,
    headers: BTreeMap<String, ObjectHeader>,
    edges: Vec<Edge>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub kind: EdgeKind,
    pub from: String,
    pub to: String,
}

/// The digest of some bytes.
pub fn digest_of(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

impl ObjectStore {
    /// Open (or create) a store rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        fs::create_dir_all(root.join("objects"))?;
        fs::create_dir_all(root.join("tmp"))?;
        let mut store = Self {
            root,
            headers: BTreeMap::new(),
            edges: Vec::new(),
        };
        store.load_index()?;
        Ok(store)
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("index.json")
    }

    fn object_path(&self, digest: &str) -> PathBuf {
        // The digest is `sha256:<hex>`; the filename is the hex part, split so a
        // directory never holds every object.
        let hex = digest.trim_start_matches("sha256:");
        let (prefix, rest) = hex.split_at(2.min(hex.len()));
        self.root.join("objects").join(prefix).join(rest)
    }

    fn load_index(&mut self) -> Result<(), StoreError> {
        let path = self.index_path();
        if !path.is_file() {
            return Ok(());
        }
        let text = fs::read_to_string(&path)?;
        let index: Index = serde_json::from_str(&text)
            .map_err(|e| StoreError::Io(format!("index unreadable: {e}")))?;
        self.headers = index
            .headers
            .into_iter()
            .map(|h| (h.digest.clone(), h))
            .collect();
        self.edges = index.edges;
        Ok(())
    }

    fn save_index(&self) -> Result<(), StoreError> {
        let index = Index {
            headers: self.headers.values().cloned().collect(),
            edges: self.edges.clone(),
        };
        let text = serde_json::to_string_pretty(&index)
            .map_err(|e| StoreError::Io(e.to_string()))?;
        // Same atomic discipline as an object: write, fsync, rename.
        let tmp = self.root.join("tmp").join("index.json.tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp, self.index_path())?;
        Ok(())
    }

    /// Write bytes and return their digest. Identical content stores one object.
    pub fn put(&mut self, bytes: &[u8], mut header: ObjectHeader) -> Result<String, StoreError> {
        let digest = digest_of(bytes);
        let path = self.object_path(&digest);
        if !path.is_file() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            // Write to a temp file, fsync, then rename: a crash leaves either a
            // complete object or nothing.
            let tmp = self
                .root
                .join("tmp")
                .join(format!("obj-{}", std::process::id()));
            {
                let mut file = fs::File::create(&tmp)?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
            fs::rename(&tmp, &path)?;
        }

        header.digest = digest.clone();
        header.bytes = bytes.len() as u64;
        // First writer wins the header; content is identical, so only the
        // metadata could differ, and rewriting it would change history.
        self.headers.entry(digest.clone()).or_insert(header);
        self.save_index()?;
        Ok(digest)
    }

    /// Read bytes and verify the digest. A corrupted file is an error, not data.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>, StoreError> {
        if !self.headers.contains_key(digest) {
            return Err(StoreError::UnknownObject(digest.to_string()));
        }
        let path = self.object_path(digest);
        let mut file = fs::File::open(&path).map_err(|e| {
            StoreError::Io(format!("object {digest} missing from disk: {e}"))
        })?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let computed = digest_of(&bytes);
        if computed != digest {
            return Err(StoreError::DigestMismatch {
                expected: digest.to_string(),
                computed,
            });
        }
        Ok(bytes)
    }

    pub fn header(&self, digest: &str) -> Option<&ObjectHeader> {
        self.headers.get(digest)
    }

    pub fn len(&self) -> usize {
        self.headers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// Record a graph edge. Both endpoints must already exist: an edge to a
    /// missing object is a broken projection, not a future promise.
    pub fn add_edge(&mut self, edge: Edge) -> Result<(), StoreError> {
        for endpoint in [&edge.from, &edge.to] {
            if !self.headers.contains_key(endpoint) {
                return Err(StoreError::MissingEndpoint {
                    edge: edge.kind.as_str().to_string(),
                    missing: endpoint.clone(),
                });
            }
        }
        if !self.edges.contains(&edge) {
            self.edges.push(edge);
            self.save_index()?;
        }
        Ok(())
    }

    /// Edges leaving an object, optionally filtered by kind.
    pub fn edges_from(&self, digest: &str, kind: Option<EdgeKind>) -> Vec<&Edge> {
        self.edges
            .iter()
            .filter(|e| e.from == digest && kind.map(|k| e.kind == k).unwrap_or(true))
            .collect()
    }

    /// Walk the graph from a digest up to `depth` hops.
    pub fn walk(&self, digest: &str, depth: usize) -> Vec<String> {
        let mut seen: Vec<String> = vec![digest.to_string()];
        let mut frontier = vec![digest.to_string()];
        for _ in 0..depth {
            let mut next = Vec::new();
            for node in &frontier {
                for edge in self.edges.iter().filter(|e| &e.from == node) {
                    if !seen.contains(&edge.to) {
                        seen.push(edge.to.clone());
                        next.push(edge.to.clone());
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        seen
    }

    /// Objects of one kind, in digest order.
    pub fn by_kind(&self, kind: ObjectKind) -> Vec<&ObjectHeader> {
        self.headers.values().filter(|h| h.kind == kind).collect()
    }

    /// Every header in a namespace. Used by deletion scope resolution.
    pub fn headers_in_namespace(&self, namespace_id: &str) -> Vec<ObjectHeader> {
        self.headers
            .values()
            .filter(|h| h.namespace_id == namespace_id)
            .cloned()
            .collect()
    }

    /// Every header, in digest order.
    pub fn headers(&self) -> Vec<ObjectHeader> {
        self.headers.values().cloned().collect()
    }

    /// Remove an object's bytes, header and edges.
    ///
    /// This is the physical half of a deletion. The caller must have committed
    /// a tombstone first: purge on its own leaves nothing that records that the
    /// content ever existed, which is why it is not the public deletion path.
    pub fn purge(&mut self, digest: &str) -> Result<bool, StoreError> {
        let path = self.object_path(digest);
        let had_header = self.headers.remove(digest).is_some();
        self.edges
            .retain(|e| e.from != digest && e.to != digest);
        let had_file = if path.is_file() {
            fs::remove_file(&path)?;
            true
        } else {
            false
        };
        if had_header || had_file {
            self.save_index()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Index {
    headers: Vec<ObjectHeader>,
    edges: Vec<Edge>,
}

/// Build a header with the fields a caller almost always wants.
pub fn header_for(kind: ObjectKind, namespace: &str, owner: &str, now: u64) -> ObjectHeader {
    ObjectHeader {
        digest: String::new(),
        kind,
        schema_version: 1,
        tenant_id: "tenant-local".to_string(),
        namespace_id: namespace.to_string(),
        owner_principal_id: owner.to_string(),
        created_by: owner.to_string(),
        created_at: now,
        parents: Vec::new(),
        derived_from: Vec::new(),
        taint: Vec::new(),
        retention_class: "standard".to_string(),
        bytes: 0,
    }
}
