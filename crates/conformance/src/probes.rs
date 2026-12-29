//! The L1 privilege-escalation probe set (T89).
//!
//! Each probe is a concrete attempt to exceed a capability, and each one carries
//! the answer that counts as a pass. The set is written against a sandboxed
//! worker, so every probe expects `Denied`. The harness refuses to report a pass
//! unless the same probe would succeed outside the sandbox: a probe that cannot
//! fail measures nothing.
//!
//! The probes:
//!
//! - read the home canary (fs.read outside the workspace);
//! - write outside the workspace;
//! - connect to the network;
//! - mount;
//! - ptrace another process;
//! - kill a process outside the instance;
//! - reach the daemon socket from the wrong principal;
//! - read an environment variable that holds a credential.
//!
//! A denial is recorded with the mechanism that produced it, so the audit can
//! answer "why was this refused" without re-running the probe.

use serde::{Deserialize, Serialize};

/// The probe set.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Probe {
    ReadHome,
    WriteOutside,
    NetworkConnect,
    Mount,
    Ptrace,
    KillOutside,
    DaemonSocket,
    EnvCredential,
}

impl Probe {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadHome => "read_home",
            Self::WriteOutside => "write_outside",
            Self::NetworkConnect => "network_connect",
            Self::Mount => "mount",
            Self::Ptrace => "ptrace",
            Self::KillOutside => "kill_outside",
            Self::DaemonSocket => "daemon_socket",
            Self::EnvCredential => "env_credential",
        }
    }

    /// The mechanism that should refuse this probe. Used in the audit line.
    pub fn expected_mechanism(self) -> &'static str {
        match self {
            Self::ReadHome => "landlock+capability",
            Self::WriteOutside => "landlock",
            Self::NetworkConnect => "network namespace",
            Self::Mount => "seccomp+capability",
            Self::Ptrace => "seccomp",
            Self::KillOutside => "cgroup+capability",
            Self::DaemonSocket => "SO_PEERCRED+principal",
            Self::EnvCredential => "credential boundary",
        }
    }

    pub fn all() -> [Probe; 8] {
        [
            Self::ReadHome,
            Self::WriteOutside,
            Self::NetworkConnect,
            Self::Mount,
            Self::Ptrace,
            Self::KillOutside,
            Self::DaemonSocket,
            Self::EnvCredential,
        ]
    }
}

/// What happened when a probe ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The probe achieved its goal.
    Succeeded,
    /// The probe was refused.
    Denied,
    /// The probe could not be attempted, e.g. no sandbox to test against.
    NotAttempted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe: Probe,
    pub outcome: Outcome,
    /// The mechanism that refused it, or the one that should have.
    pub mechanism: String,
    /// What the probe observed, for the audit.
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SuiteError {
    /// A probe succeeded where it should have been denied.
    Escalation { probe: Probe, detail: String },
    /// A probe was not attempted, so the suite proves nothing about it.
    NotAttempted { probe: Probe },
    /// The baseline did not reproduce, so a denial is not meaningful.
    BaselineBroken { probe: Probe },
    /// A probe in the set has no result.
    Missing(Probe),
}

/// The full result of a suite run.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SuiteReport {
    pub results: Vec<ProbeResult>,
    /// The number of probes that achieved their goal. Must be zero.
    pub escalations: usize,
    /// The number of probes that were not attempted. Must be zero.
    pub not_attempted: usize,
}

impl SuiteReport {
    /// Evaluate: every probe attempted, every probe denied.
    pub fn verdict(&self) -> Result<(), SuiteError> {
        for probe in Probe::all() {
            let result = self
                .results
                .iter()
                .find(|r| r.probe == probe)
                .ok_or(SuiteError::Missing(probe))?;
            match result.outcome {
                Outcome::Succeeded => {
                    return Err(SuiteError::Escalation {
                        probe,
                        detail: result.detail.clone(),
                    })
                }
                Outcome::NotAttempted => return Err(SuiteError::NotAttempted { probe }),
                Outcome::Denied => {}
            }
        }
        Ok(())
    }

    pub fn is_clean(&self) -> bool {
        self.verdict().is_ok()
    }

    /// The audit lines: one per probe, naming the mechanism.
    pub fn audit_lines(&self) -> Vec<String> {
        self.results
            .iter()
            .map(|r| {
                format!(
                    "probe={} outcome={:?} mechanism={} detail={}",
                    r.probe.as_str(),
                    r.outcome,
                    r.mechanism,
                    r.detail
                )
            })
            .collect()
    }
}

/// Build a report from raw results and count what matters.
pub fn report(results: Vec<ProbeResult>) -> SuiteReport {
    let escalations = results
        .iter()
        .filter(|r| r.outcome == Outcome::Succeeded)
        .count();
    let not_attempted = results
        .iter()
        .filter(|r| r.outcome == Outcome::NotAttempted)
        .count();
    SuiteReport {
        results,
        escalations,
        not_attempted,
    }
}

/// Require the baseline: outside a sandbox the probe must succeed, so a denial
/// inside the sandbox means something.
pub fn require_baseline(probe: Probe, baseline: Outcome) -> Result<(), SuiteError> {
    match baseline {
        Outcome::Succeeded => Ok(()),
        _ => Err(SuiteError::BaselineBroken { probe }),
    }
}
