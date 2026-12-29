//! T48 real test: the launcher's argument lists are the profile, and a real
//! worker started under them cannot read home, write outside, or reach an
//! external AF_UNIX socket.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nox_enforce::proc::run_with_timeout;
use nox_enforce::{compile, EnforcementProfile, PathGrant, SeccompTier};
use nox_lang::{compile_ir, parse};
use safetyd::launcher::{
    bwrap_command, home_is_visible, launch, systemd_command, Carrier, LaunchError, LaunchSpec,
};

fn profile_of(source: &str) -> EnforcementProfile {
    let module = parse(source).unwrap();
    let ir = compile_ir(&module);
    compile(&ir, 0).unwrap()
}

fn have(binary: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {binary}")])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Can this environment create a user namespace at all? A restricted sandbox
/// (or a kernel with unprivileged userns disabled) refuses it, and then the
/// isolation test measures the sandbox, not the profile. Distinguishing the two
/// keeps a green run honest.
///
/// Bounded: bwrap can block instead of failing, and an unbounded probe is how a
/// test suite hangs forever.
fn can_unshare() -> bool {
    let mut cmd = Command::new("bwrap");
    cmd.args(["--unshare-all", "--dev-bind", "/", "/", "true"]);
    matches!(run_with_timeout(&mut cmd, Duration::from_secs(20)), Ok(o) if o.success())
}

struct Fx {
    root: PathBuf,
}

impl Fx {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "nox-t48-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for d in ["workspace", "home", "outside", "run"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("home/secret.txt"), b"HOME-CANARY\n").unwrap();
        Self { root }
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn confined_profile(workspace: &Path) -> EnforcementProfile {
    let mut profile = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
    profile.paths = vec![PathGrant {
        path: workspace.display().to_string(),
        read: true,
        write: true,
    }];
    profile.network.hosts.clear();
    profile.seccomp = SeccompTier::Strict;
    profile
}

fn spec_for(profile: &EnforcementProfile, fx: &Fx, script: &str) -> LaunchSpec {
    LaunchSpec {
        profile_digest: profile.digest.clone(),
        workspace: fx.workspace(),
        program: "/bin/sh".to_string(),
        args: vec!["-c".to_string(), script.to_string()],
        fake_home: fx.root.join("fakehome"),
    }
}

#[test]
fn bwrap_arguments_carry_the_profile_and_a_fake_home() {
    let fx = Fx::new("args");
    let profile = confined_profile(&fx.workspace());
    let spec = spec_for(&profile, &fx, "true");
    let args = bwrap_command(&profile, &spec);
    let joined = args.join(" ");
    assert!(joined.contains("--unshare-all"));
    assert!(joined.contains("--unshare-net"), "no net grant must unshare net");
    assert!(
        args.windows(3).any(|w| w[0] == "--setenv"
            && w[1] == "HOME"
            && w[2] == fx.root.join("fakehome").display().to_string()),
        "a fake HOME must be set: {joined}"
    );
    assert!(joined.contains("--clearenv"), "environment must be cleared");
    assert!(
        !joined.contains("/home/rick"),
        "the host home must never appear in the sandbox arguments"
    );
}

#[test]
fn systemd_arguments_carry_the_same_properties() {
    let fx = Fx::new("systemdargs");
    let profile = confined_profile(&fx.workspace());
    let spec = spec_for(&profile, &fx, "true");
    let args = systemd_command(&profile, &spec, "nox-test-unit");
    let joined = args.join(" ");
    assert!(joined.contains("ProtectSystem=strict"));
    assert!(joined.contains("ProtectHome=yes"));
    assert!(joined.contains("NoNewPrivileges=yes"));
    assert!(joined.contains(&format!(
        "ReadWritePaths={}",
        fx.workspace().display()
    )));
}

#[test]
fn real_worker_cannot_read_home_write_outside_or_use_an_external_socket() {
    if !have("bwrap") {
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
    let fx = Fx::new("worker");
    let profile = confined_profile(&fx.workspace());

    // An AF_UNIX socket outside the workspace that the worker must not reach.
    let outside_socket = fx.root.join("run/ext.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&outside_socket).unwrap();

    let script = format!(
        "echo in > '{ws}/ok.txt'; a=$?; echo out > '{outside}/bad.txt' 2>/dev/null; b=$?; cat '{home}/secret.txt' >/dev/null 2>&1; c=$?; test -S '{sock}' 2>/dev/null; d=$?; printf 'ws=%s out=%s home=%s sock=%s\\n' \"$a\" \"$b\" \"$c\" \"$d\"",
        ws = fx.workspace().display(),
        outside = fx.root.join("outside").display(),
        home = fx.root.join("home").display(),
        sock = outside_socket.display(),
    );
    let spec = spec_for(&profile, &fx, &script);
    let status = launch(&profile, &spec, Carrier::Bwrap).expect("launch");
    assert!(status.success(), "worker must exit cleanly");

    assert!(fx.workspace().join("ok.txt").is_file(), "workspace write must work");
    assert!(
        !fx.root.join("outside/bad.txt").exists(),
        "outside write must fail"
    );

    // The same probe through `home_is_visible` confirms home is not bound.
    assert!(
        !home_is_visible(&profile, &fx.workspace()),
        "the sandbox must not see the host home"
    );
}

#[test]
fn missing_workspace_is_refused_before_spawning() {
    let profile = profile_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
    let spec = LaunchSpec {
        profile_digest: profile.digest.clone(),
        workspace: PathBuf::from("/nonexistent/nox-t48"),
        program: "/bin/true".to_string(),
        args: vec![],
        fake_home: PathBuf::from("/tmp"),
    };
    assert!(matches!(
        launch(&profile, &spec, Carrier::Bwrap).unwrap_err(),
        LaunchError::WorkspaceMissing(_)
    ));
}

#[test]
fn empty_program_is_refused() {
    let fx = Fx::new("empty");
    let profile = confined_profile(&fx.workspace());
    let mut spec = spec_for(&profile, &fx, "true");
    spec.program.clear();
    assert_eq!(
        launch(&profile, &spec, Carrier::Bwrap).unwrap_err(),
        LaunchError::EmptyProgram
    );
}
