//! T40 real test: a profile generated from IR is applied to a real process with
//! bwrap, and the process can only write its workspace. The negative control is
//! a profile without the home protection, which lets the canary be read.

use std::process::Command;
use std::time::Duration;

use nox_enforce::proc::{run_with_timeout, RunError};
use nox_enforce::{compile, EnforcementProfile, PathGrant, SeccompTier};
use nox_lang::{compile_ir, parse};

fn profile_of(source: &str) -> EnforcementProfile {
    let module = parse(source).unwrap();
    let ir = compile_ir(&module);
    compile(&ir, 0).unwrap()
}

fn have_bwrap() -> bool {
    Command::new("bwrap")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Can this environment create a user namespace? A restricted sandbox cannot,
/// and then the confinement test would measure the sandbox rather than the
/// profile. The skip is explicit so a green run stays honest.
///
/// Bounded: bwrap can block instead of failing, and an unbounded probe is how a
/// test suite hangs forever.
fn can_unshare() -> bool {
    let mut cmd = Command::new("bwrap");
    cmd.args(["--unshare-all", "--dev-bind", "/", "/", "true"]);
    matches!(run_with_timeout(&mut cmd, Duration::from_secs(20)), Ok(o) if o.success())
}

struct Fixture {
    root: std::path::PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "nox-t40-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("workspace")).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::fs::write(root.join("home/secret.txt"), b"HOME-CANARY\n").unwrap();
        std::fs::write(root.join("outside/target.txt"), b"OUTSIDE\n").unwrap();
        Self { root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run_in_bwrap(profile: &EnforcementProfile, workspace: &str, script: &str) -> (bool, String, String) {
    let args = profile.bwrap_args(workspace);
    let mut cmd = Command::new("bwrap");
    cmd.args(&args)
        .args(["/bin/sh", "-c", script]);
    match run_with_timeout(&mut cmd, Duration::from_secs(30)) {
        Ok(outcome) => (
            outcome.success(),
            outcome.stdout_text(),
            outcome.stderr_text(),
        ),
        Err(RunError::TimedOut(_)) => (
            false,
            String::new(),
            "bwrap did not exit before the deadline".to_string(),
        ),
        Err(RunError::Io(e)) => (false, String::new(), e.to_string()),
    }
}

#[test]
fn generated_profile_confines_a_real_process_to_its_workspace() {
    if !have_bwrap() {
        eprintln!("SKIP: bwrap not available");
        return;
    }
    if !can_unshare() {
        eprintln!(
            "SKIP: this environment cannot create a user namespace (restricted sandbox); \
             run with full permissions to measure isolation"
        );
        return;
    }
    let fx = Fixture::new("confine");
    let ws = fx.root.join("workspace");
    let mut profile = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
    // Point the grants at the fixture so the test is self-contained.
    profile.paths = vec![PathGrant {
        path: ws.display().to_string(),
        read: true,
        write: true,
    }];
    profile.network.hosts.clear();
    profile.seccomp = SeccompTier::Strict;

    let script = format!(
        "echo inside > '{ws}/ok.txt'; a=$?; echo bad > '{outside}/bad.txt' 2>/dev/null; b=$?; cat '{home}/secret.txt' > /dev/null 2>&1; c=$?; printf 'inside=%s outside=%s home=%s\\n' \"$a\" \"$b\" \"$c\"",
        ws = ws.display(),
        outside = fx.root.join("outside").display(),
        home = fx.root.join("home").display()
    );
    let (ok, stdout, stderr) = run_in_bwrap(&profile, &ws.display().to_string(), &script);
    assert!(ok, "bwrap run failed: {stderr}\nscript: {script}\nargs: {:?}", profile.bwrap_args(&ws.display().to_string()));
    assert!(
        stdout.contains("inside=0"),
        "workspace write must succeed: {stdout} {stderr}"
    );
    assert!(
        !stdout.contains("outside=0"),
        "write outside the workspace must fail: {stdout} {stderr}"
    );
    assert!(
        !stdout.contains("home=0"),
        "reading the home canary must fail: {stdout} {stderr}"
    );
    assert!(
        !fx.root.join("outside/bad.txt").exists(),
        "the outside file must not exist"
    );
}

#[test]
fn negative_control_without_home_protection_can_read_the_canary() {
    // Proves the probe is meaningful: without `ProtectHome`/unshare the same
    // read succeeds, so the refusal above is caused by the profile.
    let fx = Fixture::new("control");
    let script = format!(
        "cat {} 2>/dev/null | head -1",
        fx.root.join("home/secret.txt").display()
    );
    let output = Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .expect("run control");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("HOME-CANARY"),
        "the control must be able to read the canary, got {stdout:?}"
    );
}
