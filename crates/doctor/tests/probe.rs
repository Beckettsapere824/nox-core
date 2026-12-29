//! T30: doctor reports what is really present. The negative case is the
//! important one: with `bwrap` hidden from PATH, doctor must say Missing.

use std::process::Command;

use nox_doctor::{cross_check, landlock_abi, probe_all, Status};

fn doctor_with_path(path: &str, args: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_nox-doctor"))
        .args(args)
        .env("PATH", path)
        .output()
        .expect("run nox-doctor");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
    )
}

#[test]
fn doctor_matches_kernel_and_systemd_reality() {
    let report = probe_all();

    let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(report.kernel, osrelease, "kernel string must be the real one");

    let systemd = report
        .probes
        .iter()
        .find(|p| p.name == "systemd")
        .expect("systemd probe");
    match cross_check("systemctl", &["--version"]) {
        Some(version) => {
            assert_eq!(systemd.status, Status::Ok);
            assert!(
                version.starts_with(&systemd.detail) || systemd.detail.contains(&version),
                "doctor systemd detail {:?} must match systemctl {:?}",
                systemd.detail,
                version
            );
        }
        None => assert_eq!(systemd.status, Status::Missing),
    }

    // Landlock ABI must match a direct syscall, not a guess.
    let landlock = report
        .probes
        .iter()
        .find(|p| p.name == "landlock")
        .expect("landlock probe");
    match landlock_abi() {
        Ok(abi) => {
            assert_eq!(landlock.status, Status::Ok);
            assert_eq!(landlock.detail, format!("ABI {abi}"));
        }
        Err(_) => assert_eq!(landlock.status, Status::Missing),
    }
}

#[test]
fn hidden_bwrap_is_reported_missing_not_assumed() {
    // A PATH with the usual system directories but no bwrap.
    let empty = std::env::temp_dir().join(format!("nox-t30-empty-path-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&empty);
    std::fs::create_dir_all(&empty).unwrap();

    let (code, text) = doctor_with_path(&empty.display().to_string(), &[]);
    assert_eq!(code, 2, "missing capability must exit non-zero: {text}");
    assert!(
        text.contains("MISSING"),
        "doctor must print MISSING for hidden tools: {text}"
    );
    assert!(
        text.contains("bubblewrap"),
        "bubblewrap probe must be present: {text}"
    );

    let (_, json) = doctor_with_path(&empty.display().to_string(), &["--json"]);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("json output");
    let probes = parsed["probes"].as_array().expect("probes array");
    let bwrap = probes
        .iter()
        .find(|p| p["name"] == "bubblewrap")
        .expect("bubblewrap entry");
    assert_eq!(bwrap["status"], "missing");
    assert!(
        !bwrap["degradation"].as_str().unwrap_or("").is_empty(),
        "a missing capability must name its degradation"
    );

    let _ = std::fs::remove_dir_all(&empty);
}

#[test]
fn real_path_reports_present_tools_as_ok() {
    let path = std::env::var("PATH").unwrap_or_default();
    let (_, json) = doctor_with_path(&path, &["--json"]);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("json output");
    let probes = parsed["probes"].as_array().unwrap();
    let bwrap = probes.iter().find(|p| p["name"] == "bubblewrap").unwrap();
    // On this host bwrap exists; if a future host lacks it the assertion flips
    // through the same probe rather than through an assumption.
    let bwrap_on_path = std::process::Command::new("sh")
        .args(["-c", "command -v bwrap"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if bwrap_on_path {
        assert_eq!(bwrap["status"], "ok", "bwrap is on PATH and must be ok");
    } else {
        assert_eq!(bwrap["status"], "missing");
    }
}
