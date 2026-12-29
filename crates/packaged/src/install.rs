//! Install transactions and the generation pointer (T76).
//!
//! An install is a transaction with a single atomic commit point: the generation
//! pointer. Everything before the pointer flip is staged under a new generation
//! directory; everything after is bookkeeping. A crash at any point leaves either
//! the old pointer or the new one, never a half-installed state.
//!
//! The pointer itself is written with the same discipline as the object store:
//! write to a temporary file, fsync, rename. A rename within one filesystem is
//! atomic, so the pointer is either the old content or the new content.
//!
//! Uninstall keeps data by default. Removing a package is not the same as
//! deleting the user's work, and a package that wants its data removed must say
//! so through the deletion path (T65), not by uninstalling.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The generation pointer. `active` is the generation that runs.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GenerationPointer {
    pub active: Option<String>,
    /// Every generation ever installed, newest last. A rollback moves `active`
    /// back along this list; it never deletes history.
    pub generations: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallPhase {
    Staged,
    Committed,
    RolledBack,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstallRecord {
    pub package_id: String,
    pub version: String,
    pub generation: String,
    pub manifest_digest: String,
    pub phase: InstallPhase,
    pub started_at: u64,
    pub committed_at: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstallError {
    Io(String),
    /// A package with this id is already installed at a different generation and
    /// the caller asked to install without an upgrade decision.
    AlreadyInstalled { package_id: String, version: String },
    /// The generation pointer is unreadable.
    BadPointer(String),
    /// The staged content does not match the manifest digest.
    DigestMismatch { expected: String, computed: String },
    UnknownGeneration(String),
    /// A concurrent install holds the lock.
    Locked,
}

impl From<std::io::Error> for InstallError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// A staged install, before the pointer flips.
pub struct StagedInstall {
    pub package_id: String,
    pub version: String,
    pub generation: String,
    pub manifest_digest: String,
    staged_dir: PathBuf,
}

/// The package store: generations on disk plus one pointer.
pub struct PackageStore {
    root: PathBuf,
    lock: bool,
}

impl PackageStore {
    /// Open (or create) a store rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, InstallError> {
        let root = root.into();
        fs::create_dir_all(root.join("generations"))?;
        fs::create_dir_all(root.join("tmp"))?;
        Ok(Self { root, lock: false })
    }

    fn pointer_path(&self) -> PathBuf {
        self.root.join("pointer.json")
    }

    fn record_path(&self) -> PathBuf {
        self.root.join("installs.json")
    }

    /// Read the pointer. A missing pointer is an empty store, not an error.
    pub fn pointer(&self) -> Result<GenerationPointer, InstallError> {
        let path = self.pointer_path();
        if !path.is_file() {
            return Ok(GenerationPointer::default());
        }
        let text = fs::read_to_string(&path)?;
        serde_json::from_str(&text).map_err(|e| InstallError::BadPointer(e.to_string()))
    }

    fn write_pointer(&self, pointer: &GenerationPointer) -> Result<(), InstallError> {
        let text = serde_json::to_string_pretty(pointer)
            .map_err(|e| InstallError::BadPointer(e.to_string()))?;
        let tmp = self.root.join("tmp").join("pointer.json.tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp, self.pointer_path())?;
        Ok(())
    }

    /// The install records, oldest first.
    pub fn records(&self) -> Result<Vec<InstallRecord>, InstallError> {
        let path = self.record_path();
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path)?;
        serde_json::from_str(&text).map_err(|e| InstallError::BadPointer(e.to_string()))
    }

    fn write_records(&self, records: &[InstallRecord]) -> Result<(), InstallError> {
        let text = serde_json::to_string_pretty(records)
            .map_err(|e| InstallError::BadPointer(e.to_string()))?;
        let tmp = self.root.join("tmp").join("installs.json.tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp, self.record_path())?;
        Ok(())
    }

    /// Stage a package. No pointer change happens here.
    ///
    /// The staged directory is a new generation directory. If the process dies
    /// now, the pointer still names the old generation and the staged directory
    /// is garbage that the next `recover` removes.
    pub fn stage(
        &mut self,
        package_id: &str,
        version: &str,
        manifest_digest: &str,
        content: &[u8],
        now: u64,
    ) -> Result<StagedInstall, InstallError> {
        if self.lock {
            return Err(InstallError::Locked);
        }
        let generation = format!(
            "{package_id}@{version}+{now}+{}",
            &manifest_digest.trim_start_matches("sha256:")[..8.min(manifest_digest.len() - 7)]
        );
        let staged_dir = self.root.join("generations").join(&generation);
        fs::create_dir_all(&staged_dir)?;
        fs::write(staged_dir.join("content"), content)?;

        let mut records = self.records()?;
        records.push(InstallRecord {
            package_id: package_id.to_string(),
            version: version.to_string(),
            generation: generation.clone(),
            manifest_digest: manifest_digest.to_string(),
            phase: InstallPhase::Staged,
            started_at: now,
            committed_at: None,
        });
        self.write_records(&records)?;

        Ok(StagedInstall {
            package_id: package_id.to_string(),
            version: version.to_string(),
            generation,
            manifest_digest: manifest_digest.to_string(),
            staged_dir,
        })
    }

    /// Commit a staged install: flip the pointer.
    ///
    /// This is the only atomic step. After it returns, the new generation is
    /// active; before it returns, the old one is.
    pub fn commit(
        &mut self,
        staged: StagedInstall,
        now: u64,
    ) -> Result<GenerationPointer, InstallError> {
        // Re-verify the staged bytes against the manifest digest, so a crash
        // that truncated the file is caught before the pointer moves.
        let content = fs::read(staged.staged_dir.join("content"))?;
        let computed = digest_of(&content);
        if computed != staged.manifest_digest {
            let _ = fs::remove_dir_all(&staged.staged_dir);
            return Err(InstallError::DigestMismatch {
                expected: staged.manifest_digest,
                computed,
            });
        }

        let mut pointer = self.pointer()?;
        pointer.generations.push(staged.generation.clone());
        pointer.active = Some(staged.generation.clone());
        self.write_pointer(&pointer)?;

        let mut records = self.records()?;
        for record in records.iter_mut() {
            if record.generation == staged.generation {
                record.phase = InstallPhase::Committed;
                record.committed_at = Some(now);
            }
        }
        self.write_records(&records)?;

        self.lock = false;
        Ok(pointer)
    }

    /// Roll back to the previous generation.
    pub fn rollback(&mut self, now: u64) -> Result<GenerationPointer, InstallError> {
        let mut pointer = self.pointer()?;
        let active = pointer
            .active
            .clone()
            .ok_or_else(|| InstallError::UnknownGeneration("none active".to_string()))?;
        let position = pointer
            .generations
            .iter()
            .position(|g| g == &active)
            .ok_or_else(|| InstallError::UnknownGeneration(active.clone()))?;
        if position == 0 {
            return Err(InstallError::UnknownGeneration(
                "no previous generation".to_string(),
            ));
        }
        let previous = pointer.generations[position - 1].clone();
        pointer.active = Some(previous.clone());
        self.write_pointer(&pointer)?;

        let mut records = self.records()?;
        for record in records.iter_mut() {
            if record.generation == active {
                record.phase = InstallPhase::RolledBack;
                record.committed_at = Some(now);
            }
        }
        self.write_records(&records)?;
        Ok(pointer)
    }

    /// The content of the active generation, or `None` for an empty store.
    pub fn active_content(&self) -> Result<Option<Vec<u8>>, InstallError> {
        let pointer = self.pointer()?;
        match pointer.active {
            Some(generation) => {
                let path = self.root.join("generations").join(&generation).join("content");
                Ok(Some(fs::read(path)?))
            }
            None => Ok(None),
        }
    }

    /// Remove staged generations that never committed. Called at startup.
    ///
    /// This is the recovery path: a crash between `stage` and `commit` leaves a
    /// directory that no pointer names, and it is safe to delete because nothing
    /// ever referenced it.
    pub fn recover(&mut self) -> Result<Vec<String>, InstallError> {
        let pointer = self.pointer()?;
        let mut removed = Vec::new();
        let generations_dir = self.root.join("generations");
        if !generations_dir.is_dir() {
            return Ok(removed);
        }
        for entry in fs::read_dir(&generations_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !pointer.generations.contains(&name) {
                fs::remove_dir_all(entry.path())?;
                removed.push(name);
            }
        }
        Ok(removed)
    }

    /// Uninstall the active generation. Data is kept: the generation directory
    /// stays on disk and only the pointer moves.
    pub fn uninstall(&mut self, now: u64) -> Result<GenerationPointer, InstallError> {
        let mut pointer = self.pointer()?;
        pointer.active = None;
        self.write_pointer(&pointer)?;
        let mut records = self.records()?;
        for record in records.iter_mut() {
            if record.committed_at.is_none() {
                record.phase = InstallPhase::RolledBack;
                record.committed_at = Some(now);
            }
        }
        self.write_records(&records)?;
        Ok(pointer)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

pub fn digest_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
