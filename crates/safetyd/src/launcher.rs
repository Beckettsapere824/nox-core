//! Launcher: apply an enforcement profile to a real worker process.
//!
//! Two carriers, one profile:
//! - `bwrap`: mount/PID/IPC/net namespaces, read-only binds, a fake HOME.
//! - `systemd-run --user`: a transient scope with the same properties, so a
//!   worker can be frozen or killed by systemd.
//!
//! The launcher is the only component allowed to build the sandbox. A worker
//! cannot widen its own profile: it never sees the profile, only the result.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use nox_enforce::proc::{run_with_timeout, RunError};
use nox_enforce::EnforcementProfile;
use serde::{Deserialize, Serialize};

/// Deadline for any external carrier call. A probe that can hang is a CI job
/// that never reports.
pub const CARRIER_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub profile_digest: String,
    pub workspace: PathBuf,
    pub program: String,
    pub args: Vec<String>,
    /// Fake home inside the sandbox; the real home is never bound.
    pub fake_home: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Carrier {
    Bwrap,
    SystemdScope,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LaunchError {
    EmptyProgram,
    WorkspaceMissing(PathBuf),
    CarrierMissing(&'static str),
    /// The carrier did not exit before the deadline and was killed.
    TimedOut(&'static str),
    Spawn(String),
}

impl From<io::Error> for LaunchError {
    fn from(e: io::Error) -> Self {
        Self::Spawn(e.to_string())
    }
}

/// Build the `bwrap` argument list for a profile. Public so a test can inspect
/// it without running anything.
pub fn bwrap_command(profile: &EnforcementProfile, spec: &LaunchSpec) -> Vec<String> {
    let mut args = profile.bwrap_args(&spec.workspace.display().to_string());
    // An empty environment beyond PATH and a fake HOME: no inherited
    // credentials, and the host home is never the value of HOME.
    args.push("--clearenv".to_string());
    args.push("--setenv".to_string());
    args.push("PATH".to_string());
    args.push("/usr/bin:/bin".to_string());
    args.push("--setenv".to_string());
    args.push("HOME".to_string());
    args.push(spec.fake_home.display().to_string());
    args.push(spec.program.clone());
    args.extend(spec.args.iter().cloned());
    args
}

/// Build the `systemd-run` argument list for a profile.
pub fn systemd_command(profile: &EnforcementProfile, spec: &LaunchSpec, unit: &str) -> Vec<String> {
    let mut args = vec![
        "--user".to_string(),
        "--unit".to_string(),
        unit.to_string(),
        "--wait".to_string(),
        "--collect".to_string(),
        "--quiet".to_string(),
    ];
    for prop in profile.systemd_properties() {
        args.push("-p".to_string());
        args.push(prop);
    }
    args.push("-p".to_string());
    args.push(format!(
        "ReadWritePaths={}",
        spec.workspace.display()
    ));
    args.push("-p".to_string());
    args.push(format!("WorkingDirectory={}", spec.workspace.display()));
    args.push("-p".to_string());
    args.push(format!("Environment=HOME={}", spec.fake_home.display()));
    args.push(spec.program.clone());
    args.extend(spec.args.iter().cloned());
    args
}

fn carrier_present(binary: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join(binary).is_file()))
        .unwrap_or(false)
}

/// Run a worker under the profile and return its exit status.
///
/// The carrier call is bounded: a hanging bwrap or systemd-run is killed and
/// reported as `TimedOut`, never left to block the caller.
pub fn launch(
    profile: &EnforcementProfile,
    spec: &LaunchSpec,
    carrier: Carrier,
) -> Result<std::process::ExitStatus, LaunchError> {
    if spec.program.is_empty() {
        return Err(LaunchError::EmptyProgram);
    }
    if !spec.workspace.is_dir() {
        return Err(LaunchError::WorkspaceMissing(spec.workspace.clone()));
    }
    let (binary, args) = match carrier {
        Carrier::Bwrap => {
            if !carrier_present("bwrap") {
                return Err(LaunchError::CarrierMissing("bwrap"));
            }
            ("bwrap", bwrap_command(profile, spec))
        }
        Carrier::SystemdScope => {
            if !carrier_present("systemd-run") {
                return Err(LaunchError::CarrierMissing("systemd-run"));
            }
            let unit = format!(
                "nox-worker-{}-{}",
                std::process::id(),
                spec.profile_digest.trim_start_matches("sha256:").get(..8).unwrap_or("anon")
            );
            ("systemd-run", systemd_command(profile, spec, &unit))
        }
    };
    let mut cmd = Command::new(binary);
    cmd.args(args).stdin(Stdio::null());
    match run_with_timeout(&mut cmd, CARRIER_DEADLINE) {
        Ok(outcome) => Ok(outcome.status),
        Err(RunError::TimedOut(_)) => Err(LaunchError::TimedOut(match carrier {
            Carrier::Bwrap => "bwrap",
            Carrier::SystemdScope => "systemd-run",
        })),
        Err(RunError::Io(e)) => Err(LaunchError::Spawn(e.to_string())),
    }
}

/// Does the sandbox see the host home? It must not. Used as a probe by the
/// acceptance suite.
///
/// Bounded: a bwrap that hangs returns `true` (treat as "not proven isolated"),
/// so a caller can never mistake a hang for a pass.
pub fn home_is_visible(profile: &EnforcementProfile, workspace: &Path) -> bool {
    let spec = LaunchSpec {
        profile_digest: profile.digest.clone(),
        workspace: workspace.to_path_buf(),
        program: "/bin/sh".to_string(),
        args: vec![
            "-c".to_string(),
            "test -d /home && ls /home 2>/dev/null | head -1".to_string(),
        ],
        fake_home: workspace.join(".home"),
    };
    if !carrier_present("bwrap") {
        return true;
    }
    let mut cmd = Command::new("bwrap");
    cmd.args(bwrap_command(profile, &spec));
    match run_with_timeout(&mut cmd, CARRIER_DEADLINE) {
        Ok(o) => !o.stdout.is_empty(),
        // A timeout is not evidence of isolation.
        Err(_) => true,
    }
}
