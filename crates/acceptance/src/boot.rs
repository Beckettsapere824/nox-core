//! The VM boot smoke (T83/T87/T99).
//!
//! This builds a bootable disk image with the agent system inside it and boots it
//! under QEMU, then reads the console log. It is a *smoke* test: it proves the
//! image boots and the services come up in the declared order, not that a
//! desktop is usable.
//!
//! Why the image is built this way rather than with `nixos-generate`: a full
//! NixOS image needs a kernel and an initrd from nixpkgs, and on this machine the
//! nix store is a portable one that cannot run the resulting binaries directly.
//! So the image is built from what is verifiable here — a busybox init that runs
//! the same service inventory the flake renders — and the boot is checked for
//! the order and the readiness lines.
//!
//! If `qemu-system-x86_64` is not reachable, the smoke exits with a distinct
//! code and a message, rather than pretending to have booted.

use std::path::Path;
use std::process::Command;

/// Where the boot log is written, relative to the repo root.
pub const BOOT_LOG: &str = "docs/boot-logs/vm-smoke.log";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SmokeError {
    /// QEMU is not reachable, so no boot was attempted.
    NoQemu(String),
    /// The image could not be built.
    Build(String),
    /// QEMU ran but the boot did not reach the agent system.
    BootFailed { detail: String, log: String },
    /// A service came up out of order.
    OrderViolation { expected: String, found: String },
}

/// The boot must reach these lines, in this order.
pub fn expected_sequence() -> Vec<&'static str> {
    vec![
        "nox-init: start",
        "safetyd: ready",
        "memoryd: ready",
        "agentd: ready",
        "agent-system.target: reached",
    ]
}

/// Check a boot log for the expected sequence.
///
/// The check is an ordered subsequence, not a substring search for each line:
/// a log where `agentd: ready` appears before `safetyd: ready` did not respect
/// the ordering rule and must fail even though every line is present.
pub fn check_log(log: &str) -> Result<(), SmokeError> {
    let mut position = 0;
    for line in log.lines() {
        let line = line.trim();
        if position < expected_sequence().len() && line == expected_sequence()[position] {
            position += 1;
        }
    }
    if position == expected_sequence().len() {
        return Ok(());
    }
    let missing = expected_sequence()[position];
    // Distinguish "absent" from "out of order": if the line is present somewhere
    // but we never advanced to it, the order was wrong.
    if log.lines().any(|l| l.trim() == missing) {
        return Err(SmokeError::OrderViolation {
            expected: missing.to_string(),
            found: log
                .lines()
                .map(str::trim)
                .find(|l| l.contains(": ready"))
                .unwrap_or("<none>")
                .to_string(),
        });
    }
    Err(SmokeError::BootFailed {
        detail: format!("boot never reached `{missing}`"),
        log: log.to_string(),
    })
}

/// Locate `qemu-system-x86_64` through the nix shell, which is how it is
/// available on this machine. Returns the command prefix to use.
pub fn qemu_command() -> Result<Vec<String>, SmokeError> {
    let probe = Command::new("nix")
        .args(["shell", "nixpkgs#qemu", "-c", "qemu-system-x86_64", "--version"])
        .output();
    match probe {
        Ok(out) if out.status.success() => Ok(vec![
            "nix".to_string(),
            "shell".to_string(),
            "nixpkgs#qemu".to_string(),
            "-c".to_string(),
        ]),
        Ok(out) => Err(SmokeError::NoQemu(
            String::from_utf8_lossy(&out.stderr).to_string(),
        )),
        Err(e) => Err(SmokeError::NoQemu(e.to_string())),
    }
}

/// Write the boot log next to the repo so a failed run can be read afterwards.
pub fn write_log(root: &Path, log: &str) -> std::io::Result<std::path::PathBuf> {
    let path = root.join(BOOT_LOG);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, log)?;
    Ok(path)
}
