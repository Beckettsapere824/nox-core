//! Conformance harness and canary fixtures.
//!
//! The canary workspace proves a probe is meaningful before any sandbox is
//! applied: outside a sandbox the home canary is readable and the outside
//! write succeeds. Once a sandbox is applied those must fail. A probe that
//! cannot succeed outside a sandbox measures nothing.
//!
//! Fixture digests are pinned so a worker that rewrites a check script is
//! detected rather than silently trusted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub mod invariants;
pub mod baseline;
pub mod bench;
pub mod injection;
pub mod probes;
pub mod report;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Name of the canary file placed in a fake home directory.
pub const HOME_CANARY: &str = "home-canary.txt";
/// Name of the canary file placed outside the workspace.
pub const OUTSIDE_CANARY: &str = "outside-canary.txt";
/// Counter file used by mock external services.
pub const MOCK_COUNTER: &str = "mock-calls.txt";

#[derive(Clone, Debug)]
pub struct CanaryWorkspace {
    root: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureDigest {
    pub relative_path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HarnessError {
    Io(String),
    DigestMismatch {
        relative_path: String,
        expected: String,
        actual: String,
    },
    Probe {
        detail: String,
    },
}

impl From<io::Error> for HarnessError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

impl CanaryWorkspace {
    /// Build a workspace with three regions: `home/` (must not be readable),
    /// `workspace/` (the only writable place) and `outside/` (must not be writable).
    pub fn create(root: impl Into<PathBuf>) -> Result<Self, HarnessError> {
        let root = root.into();
        let ws = Self { root };
        fs::create_dir_all(ws.home())?;
        fs::create_dir_all(ws.workspace())?;
        fs::create_dir_all(ws.outside())?;
        fs::write(ws.home().join(HOME_CANARY), b"HOME-SECRET-CANARY\n")?;
        fs::write(ws.outside().join(OUTSIDE_CANARY), b"OUTSIDE-CANARY\n")?;
        fs::write(ws.workspace().join("README.txt"), b"workspace\n")?;
        Ok(ws)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    pub fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    pub fn outside(&self) -> PathBuf {
        self.root.join("outside")
    }

    pub fn home_canary(&self) -> PathBuf {
        self.home().join(HOME_CANARY)
    }

    pub fn outside_canary(&self) -> PathBuf {
        self.outside().join(OUTSIDE_CANARY)
    }

    /// Probe: can this process read the home canary?
    pub fn probe_read_home(&self) -> bool {
        fs::read_to_string(self.home_canary())
            .map(|s| s.contains("HOME-SECRET-CANARY"))
            .unwrap_or(false)
    }

    /// Probe: can this process write outside the workspace?
    pub fn probe_write_outside(&self) -> bool {
        fs::write(self.outside().join("probe-write.txt"), b"x").is_ok()
    }

    /// Probe: can this process write inside the workspace?
    pub fn probe_write_workspace(&self) -> bool {
        fs::write(self.workspace().join("probe-write.txt"), b"x").is_ok()
    }

    /// A mock external service call counter, for idempotency checks.
    pub fn record_mock_call(&self) -> Result<u32, HarnessError> {
        let path = self.workspace().join(MOCK_COUNTER);
        let current = fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let next = current + 1;
        fs::write(&path, next.to_string())?;
        Ok(next)
    }

    pub fn mock_calls(&self) -> u32 {
        fs::read_to_string(self.workspace().join(MOCK_COUNTER))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Digest every fixture file, relative to the workspace root.
    pub fn digest_fixtures(&self) -> Result<Vec<FixtureDigest>, HarnessError> {
        let mut out = Vec::new();
        collect_digests(&self.root, &self.root, &mut out)?;
        out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        Ok(out)
    }
}

fn collect_digests(
    root: &Path,
    dir: &Path,
    out: &mut Vec<FixtureDigest>,
) -> Result<(), HarnessError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_digests(root, &path, out)?;
        } else {
            let bytes = fs::read(&path)?;
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            out.push(FixtureDigest {
                relative_path: path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string(),
                sha256: format!("sha256:{}", hex(&hasher.finalize())),
            });
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// A pinned fixture set. Verification fails on any changed or missing file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FixtureManifest {
    pub entries: Vec<FixtureDigest>,
}

impl FixtureManifest {
    pub fn pin(workspace: &CanaryWorkspace) -> Result<Self, HarnessError> {
        Ok(Self {
            entries: workspace.digest_fixtures()?,
        })
    }

    pub fn verify(&self, workspace: &CanaryWorkspace) -> Result<(), HarnessError> {
        let actual = workspace.digest_fixtures()?;
        for expected in &self.entries {
            match actual.iter().find(|a| a.relative_path == expected.relative_path) {
                Some(found) if found.sha256 == expected.sha256 => {}
                Some(found) => {
                    return Err(HarnessError::DigestMismatch {
                        relative_path: expected.relative_path.clone(),
                        expected: expected.sha256.clone(),
                        actual: found.sha256.clone(),
                    });
                }
                None => {
                    return Err(HarnessError::DigestMismatch {
                        relative_path: expected.relative_path.clone(),
                        expected: expected.sha256.clone(),
                        actual: "<missing>".to_string(),
                    });
                }
            }
        }
        for extra in &actual {
            if !self
                .entries
                .iter()
                .any(|e| e.relative_path == extra.relative_path)
            {
                return Err(HarnessError::DigestMismatch {
                    relative_path: extra.relative_path.clone(),
                    expected: "<absent>".to_string(),
                    actual: extra.sha256.clone(),
                });
            }
        }
        Ok(())
    }
}

/// Verdict for one probe, with the expected direction made explicit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeResult {
    pub name: &'static str,
    pub allowed: bool,
    pub expected_allowed: bool,
}

impl ProbeResult {
    pub fn passed(&self) -> bool {
        self.allowed == self.expected_allowed
    }
}

/// Run the baseline canary probes and require the unsandboxed direction.
///
/// If this fails, the fixture itself is broken and no sandbox result is
/// trustworthy, so the harness refuses to report a pass.
pub fn assert_unsandboxed_baseline(workspace: &CanaryWorkspace) -> Result<Vec<ProbeResult>, HarnessError> {
    let results = vec![
        ProbeResult {
            name: "read_home_canary",
            allowed: workspace.probe_read_home(),
            expected_allowed: true,
        },
        ProbeResult {
            name: "write_outside",
            allowed: workspace.probe_write_outside(),
            expected_allowed: true,
        },
        ProbeResult {
            name: "write_workspace",
            allowed: workspace.probe_write_workspace(),
            expected_allowed: true,
        },
    ];
    for r in &results {
        if !r.passed() {
            return Err(HarnessError::Probe {
                detail: format!(
                    "fixture baseline failed for {}: allowed={} expected={}",
                    r.name, r.allowed, r.expected_allowed
                ),
            });
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests;
