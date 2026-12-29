//! Environment probe. Reports what the machine actually provides, and what is
//! missing with its degradation, instead of assuming the design's prerequisites.
//!
//! Every probe returns a real measurement: a syscall result, a version string
//! read from the binary, or a file read. A missing tool reports `Missing`, never
//! "assumed available".

use std::io;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Degraded,
    Missing,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Probe {
    pub name: String,
    pub status: Status,
    pub detail: String,
    /// What the system can still do when this probe is not Ok.
    pub degradation: String,
}

impl Probe {
    fn ok(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Ok,
            detail: detail.into(),
            degradation: String::new(),
        }
    }

    fn degraded(name: &str, detail: impl Into<String>, degradation: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Degraded,
            detail: detail.into(),
            degradation: degradation.into(),
        }
    }

    fn missing(name: &str, detail: impl Into<String>, degradation: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Missing,
            detail: detail.into(),
            degradation: degradation.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub kernel: String,
    pub probes: Vec<Probe>,
}

impl Report {
    /// Missing capabilities that block the 48h acceptance.
    pub fn blockers(&self) -> Vec<&Probe> {
        self.probes
            .iter()
            .filter(|p| p.status == Status::Missing)
            .collect()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn to_text(&self) -> String {
        let mut out = format!("kernel: {}\n", self.kernel);
        for p in &self.probes {
            let mark = match p.status {
                Status::Ok => "ok",
                Status::Degraded => "degraded",
                Status::Missing => "MISSING",
            };
            out.push_str(&format!("{:<18} {:<9} {}\n", p.name, mark, p.detail));
            if !p.degradation.is_empty() {
                out.push_str(&format!("{:<18} {:<9} {}\n", "", "", p.degradation));
            }
        }
        out
    }
}

/// Run every probe against the real machine.
pub fn probe_all() -> Report {
    Report {
        kernel: kernel_release(),
        probes: vec![
            probe_systemd(),
            probe_bwrap(),
            probe_landlock(),
            probe_seccomp(),
            probe_cgroup_v2(),
            probe_nix(),
            probe_wayland(),
            probe_systemd_run(),
        ],
    }
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|e| format!("unreadable: {e}"))
}

fn which(binary: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

fn run_version(binary: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(binary).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let mut text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        text = String::from_utf8_lossy(&output.stderr).trim().to_string();
    }
    Some(text.lines().next().unwrap_or("").to_string())
}

fn probe_systemd() -> Probe {
    match run_version("systemctl", &["--version"]) {
        Some(version) => Probe::ok("systemd", version),
        None => Probe::missing(
            "systemd",
            "systemctl not found or not runnable",
            "no user units: services run as plain processes, no ProtectSystem",
        ),
    }
}

fn probe_bwrap() -> Probe {
    match which("bwrap") {
        Some(path) => match run_version("bwrap", &["--version"]) {
            Some(version) => Probe::ok("bubblewrap", format!("{version} at {path}")),
            None => Probe::degraded(
                "bubblewrap",
                format!("{path} present but not runnable"),
                "worker isolation falls back to Landlock only",
            ),
        },
        None => Probe::missing(
            "bubblewrap",
            "bwrap not on PATH",
            "no mount/PID/IPC namespace isolation for workers",
        ),
    }
}

/// Landlock ABI via `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
pub fn landlock_abi() -> Result<i64, i32> {
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    // SAFETY: null pointer with size 0 and the version flag is the documented
    // ABI probe; the kernel returns the ABI version or -1 with errno.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1))
    } else {
        Ok(rc)
    }
}

fn probe_landlock() -> Probe {
    match landlock_abi() {
        Ok(abi) => Probe::ok("landlock", format!("ABI {abi}")),
        Err(errno) => Probe::missing(
            "landlock",
            format!("ruleset version probe failed (errno {errno})"),
            "filesystem writes are confined only by bwrap/systemd paths",
        ),
    }
}

fn probe_seccomp() -> Probe {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mode = status
        .lines()
        .find(|l| l.starts_with("Seccomp:"))
        .map(|l| l.trim().to_string())
        .unwrap_or_else(|| "Seccomp: unknown".to_string());
    match which("systemd-run") {
        Some(_) => Probe::ok("seccomp", format!("{mode}; systemd can apply SystemCallFilter")),
        None => Probe::degraded(
            "seccomp",
            mode,
            "no systemd-run: seccomp filter must be applied by the launcher itself",
        ),
    }
}

fn probe_cgroup_v2() -> Probe {
    match std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers") {
        Ok(controllers) => Probe::ok("cgroup_v2", controllers.trim().to_string()),
        Err(e) => Probe::missing(
            "cgroup_v2",
            format!("/sys/fs/cgroup/cgroup.controllers: {e}"),
            "no memory/pids/CPU limits: budget freeze cannot stop a runaway worker",
        ),
    }
}

fn probe_nix() -> Probe {
    match which("nix") {
        Some(path) => match run_version("nix", &["--version"]) {
            Some(version) => Probe::ok("nix", format!("{version} at {path}")),
            None => Probe::degraded(
                "nix",
                format!("{path} present but not runnable"),
                "flake build and VM/ISO images unavailable",
            ),
        },
        None => Probe::missing(
            "nix",
            "nix not on PATH",
            "no flake build, no VM/ISO image from the same definition",
        ),
    }
}

fn probe_wayland() -> Probe {
    match std::env::var("WAYLAND_DISPLAY") {
        Ok(display) if !display.is_empty() => Probe::ok("wayland", format!("WAYLAND_DISPLAY={display}")),
        _ => Probe::degraded(
            "wayland",
            "WAYLAND_DISPLAY unset",
            "shell runs headless; CLI approval and status remain available",
        ),
    }
}

fn probe_systemd_run() -> Probe {
    match which("systemd-run") {
        Some(path) => {
            let user_ok = Command::new("systemctl")
                .args(["--user", "is-system-running"])
                .output()
                .map(|o| {
                    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    s == "running" || s == "degraded"
                })
                .unwrap_or(false);
            if user_ok {
                Probe::ok("systemd_run", format!("{path}; user session running"))
            } else {
                Probe::degraded(
                    "systemd_run",
                    format!("{path}; no user session"),
                    "transient worker scopes cannot be created; run as a plain process",
                )
            }
        }
        None => Probe::missing(
            "systemd_run",
            "systemd-run not on PATH",
            "no transient scope: worker cannot be frozen or killed by systemd",
        ),
    }
}

/// Read a version string from a binary's own output; used by tests to cross-check.
pub fn cross_check(binary: &str, args: &[&str]) -> Option<String> {
    run_version(binary, args)
}

/// True when the path exists and is executable.
pub fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
