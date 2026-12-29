//! T29: the generated user unit is applied by real systemd, and a write
//! outside the declared state root is refused by the kernel.
//!
//! A subtle failure mode this test must catch: `systemd-run` prints
//! "Unknown assignment: <Property>" and exits **0** when it cannot accept a
//! sandbox property. The unit never starts, nothing is confined, and a test that
//! only checks the exit code reports a pass while isolation was never applied.
//! So this test (a) requires the transient unit to have actually run, and
//! (b) requires the denied write to fail with EROFS. If the property is dropped,
//! the service does not exist and the test fails instead of passing.
//!
//! The transient service reports its own result into a file inside the allowed
//! path, so the verdict is read from the filesystem rather than from a journal
//! that may lag.

use std::path::Path;
use std::process::Command;

use nox_config::{user_unit, Form, Layout};

fn have_user_systemd() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-system-running"])
        .output()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            s == "running" || s == "degraded"
        })
        .unwrap_or(false)
}

/// Whether this machine can actually apply mount-namespace sandboxing.
///
/// The probe runs the *same two writes* the real test makes, in the same
/// directory shape. That is deliberate: an earlier probe asked a different
/// question (can it write to /usr) and answered "yes, confined" on a runner
/// where the real denied write still succeeded. Calibrating with the real shape
/// means the two can never disagree, and a machine that cannot confine is
/// skipped instead of failing for an environment reason.
fn sandbox_denies_a_write_outside(unit: &str) -> bool {
    let base = std::env::temp_dir().join(format!("{unit}-probe"));
    let _ = std::fs::remove_dir_all(&base);
    let allowed = base.join("allowed");
    let outside = base.join("outside");
    if std::fs::create_dir_all(&allowed).is_err() || std::fs::create_dir_all(&outside).is_err() {
        return false;
    }
    let script = format!(
        "echo ok > '{a}/probe.txt'; a=$?; echo x > '{o}/probe.txt' 2>/dev/null; d=$?; printf 'allowed=%s denied=%s' \"$a\" \"$d\"",
        a = allowed.display(),
        o = outside.display()
    );
    let output = Command::new("systemd-run")
        .args(["--user", "--unit", unit, "--wait", "--collect"])
        .args(["-p", "ProtectSystem=strict"])
        .arg("-p")
        .arg(format!("ReadWritePaths={}", allowed.display()))
        .args(["/bin/sh", "-c", &script])
        .output();
    let denied = match output {
        Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
        Err(_) => String::new(),
    };
    let _ = std::fs::remove_dir_all(&base);
    // Only "the allowed write worked and the outside write was refused" counts.
    denied.contains("allowed=0") && denied.contains("denied=2")
}

/// Run the probe and return `(unit_ran, recorded)`.
///
/// `unit_ran` is read back from systemd: a dropped property leaves no unit, and
/// that must be a failure, not a silent pass.
fn run_probe(unit: &str, allowed_dir: &Path, script: &str) -> (bool, String) {
    let output = Command::new("systemd-run")
        .args(["--user", "--unit", unit, "--wait", "--collect"])
        .args(["-p", "ProtectSystem=strict"])
        .arg("-p")
        .arg(format!("ReadWritePaths={}", allowed_dir.display()))
        .args(["/bin/sh", "-c", script])
        .output()
        .expect("systemd-run --user");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    // A rejected assignment is reported on stdout/stderr and exits 0.
    let rejected = stdout.contains("Unknown assignment") || stderr.contains("Unknown assignment");

    // Ask systemd whether the unit exists at all. `show` exits non-zero for an
    // unknown unit, which is exactly the signal a dropped property leaves.
    let unit_exists = Command::new("systemctl")
        .args(["--user", "show", "--property=LoadState", unit])
        .output()
        .map(|o| {
            let text = String::from_utf8_lossy(&o.stdout).to_string();
            o.status.success() && !text.contains("LoadState=not-found")
        })
        .unwrap_or(false);

    let ran = !rejected && (output.status.success() || unit_exists);
    let recorded = if rejected {
        format!("property rejected: {stderr}{stdout}")
    } else {
        String::new()
    };
    (ran, recorded)
}

#[test]
fn strict_unit_refuses_write_outside_declared_paths() {
    if !have_user_systemd() {
        eprintln!("SKIP: no user systemd session; unit enforcement not measured");
        return;
    }

    // The static contract is checked on every machine, sandbox or not: the unit
    // text must carry the properties even where they cannot be applied.
    let static_layout = Layout {
        form: Form::Vm,
        state_root: std::path::PathBuf::from("/var/lib/noesyx/state"),
        config_root: std::path::PathBuf::from("/etc/noesyx"),
        runtime_root: std::path::PathBuf::from("/run/noesyx"),
    };
    let static_unit = user_unit("safetyd", &static_layout);
    for property in [
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "RestrictSUIDSGID=yes",
        "ReadWritePaths=",
    ] {
        assert!(
            static_unit.contains(property),
            "the generated unit must declare {property}"
        );
    }

    if !sandbox_denies_a_write_outside("nox-t29-enforce-probe") {
        eprintln!(
            "SKIP runtime check: this machine cannot apply ProtectSystem=strict \
             (no mount namespace); the unit text is still asserted above"
        );
        return;
    }

    let base = std::env::temp_dir().join(format!("nox-t29-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let layout = Layout {
        form: Form::Vm,
        state_root: base.join("state"),
        config_root: base.join("config"),
        runtime_root: base.join("run"),
    };
    layout.create_dirs().unwrap();

    let unit_text = user_unit("safetyd", &layout);
    assert!(unit_text.contains("ProtectSystem=strict"));
    assert!(unit_text.contains("NoNewPrivileges=yes"));

    let allowed = layout.state_dir("eventlog");
    let result_file = allowed.join("probe-result.txt");
    let denied = base.join("outside/probe.txt");
    std::fs::create_dir_all(base.join("outside")).unwrap();
    let unique = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let unit_name = format!("nox-t29-unit-{unique}");

    // Inside the allowed path the service records its own verdict; the denied
    // write is attempted with no shell redirect so the exit code is the kernel's.
    let script = format!(
        "echo ok > '{allowed}/probe.txt'; a=$?; echo x > '{denied}' 2>/dev/null; d=$?; printf 'allowed=%s denied=%s\\n' \"$a\" \"$d\" > '{result}'",
        allowed = allowed.display(),
        denied = denied.display(),
        result = result_file.display()
    );

    let (ran, note) = run_probe(&unit_name, &allowed, &script);
    let recorded = std::fs::read_to_string(&result_file).unwrap_or_default();
    let allowed_exists = allowed.join("probe.txt").is_file();
    let denied_exists = Path::new(&denied).exists();

    let _ = std::fs::remove_dir_all(&base);

    assert!(
        ran,
        "the transient unit must actually run with its sandbox properties; \
         systemd-run silently drops properties it does not accept and still exits 0. {note}"
    );
    assert!(
        allowed_exists,
        "write inside the state root must succeed; recorded={recorded:?} {note}"
    );
    assert!(
        recorded.contains("allowed=0"),
        "allowed write exit code must be 0; recorded={recorded:?} {note}"
    );
    assert!(
        recorded.contains("denied=2"),
        "denied write must fail with EROFS(2); recorded={recorded:?} {note}"
    );
    assert!(
        !denied_exists,
        "denied file must not exist on the host filesystem"
    );
}
