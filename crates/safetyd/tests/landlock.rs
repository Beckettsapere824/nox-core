//! T49: Landlock is applied to a real child process and the kernel refuses a
//! write outside the declared directory.

use std::path::PathBuf;
use std::process::Command;

use safetyd::landlock::{abi, LandlockError};

struct Fx {
    root: PathBuf,
}

impl Fx {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "nox-t49-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for d in ["writable", "readonly", "denied"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("readonly/canary.txt"), b"CANARY\n").unwrap();
        Self { root }
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn landlock_abi_is_probed_from_the_kernel() {
    match abi() {
        Ok(a) => assert!(a.0 >= 1, "ABI must be a positive version, got {}", a.0),
        Err(errno) => {
            // Landlock unavailable is a real result, not a failure of the probe.
            assert_ne!(errno, 0, "errno must be a real errno");
        }
    }
}

fn probe_binary() -> PathBuf {
    // Cargo sets this at run time; the compile-time form is unavailable for a
    // binary name with a dash in older cargo versions.
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_nox-landlock-probe") {
        return PathBuf::from(path);
    }
    // Fallback for a direct `cargo run --bin` layout.
    let mut path = std::env::current_exe().expect("current exe");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join("nox-landlock-probe")
}

#[test]
fn real_child_is_confined_to_its_writable_directory() {
    if abi().is_err() {
        eprintln!("SKIP: Landlock is not available on this kernel");
        return;
    }
    let fx = Fx::new("child");
    let binary = probe_binary();
    assert!(
        binary.is_file(),
        "probe binary must be built at {}",
        binary.display()
    );
    let output = Command::new(&binary)
        .arg(fx.root.join("writable"))
        .arg(fx.root.join("readonly"))
        .arg(fx.root.join("denied"))
        .output()
        .expect("run probe");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "probe failed: {stdout} {stderr}"
    );
    assert!(stdout.contains("confine=ok"), "ruleset must install: {stdout}");
    assert!(
        stdout.contains("write_granted=true"),
        "the granted directory must stay writable: {stdout}"
    );
    assert!(
        stdout.contains("write_denied_succeeded=false"),
        "a write outside the ruleset must be refused by the kernel: {stdout}"
    );
    assert!(
        stdout.contains("read_granted=true"),
        "a read grant must still work: {stdout}"
    );
    assert!(
        !fx.root.join("denied/probe.txt").exists(),
        "the denied file must not exist"
    );
}

#[test]
fn without_the_ruleset_the_same_write_succeeds() {
    // Negative control: the probe's denied write really would work if Landlock
    // were not applied, so the refusal above is caused by the ruleset.
    let fx = Fx::new("control");
    let ok = std::fs::write(fx.root.join("denied/probe.txt"), b"x").is_ok();
    assert!(ok, "the control write must succeed outside any ruleset");
}

#[test]
fn unsupported_landlock_is_reported_not_faked() {
    // A non-zero errno from the probe must be a real errno, and the error type
    // must carry it rather than pretending success.
    if let Err(errno) = abi() {
        let err = LandlockError::Unsupported(errno);
        assert!(format!("{err:?}").contains("Unsupported"));
    }
}
