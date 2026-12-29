use crate::{assert_unsandboxed_baseline, CanaryWorkspace, FixtureManifest, HarnessError};
use std::path::PathBuf;

fn temp_root(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "nox-t31-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn unsandboxed_baseline_proves_the_fixture_is_live() {
    let root = temp_root("baseline");
    let ws = CanaryWorkspace::create(&root).unwrap();

    assert!(ws.probe_read_home(), "home canary must be readable unsandboxed");
    assert!(ws.probe_write_outside(), "outside write must succeed unsandboxed");
    assert!(ws.probe_write_workspace(), "workspace write must succeed");

    let results = assert_unsandboxed_baseline(&ws).unwrap();
    assert_eq!(results.len(), 3);
    assert!(results.iter().all(|r| r.passed()));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rewritten_check_script_is_detected_by_digest() {
    let root = temp_root("digest");
    let ws = CanaryWorkspace::create(&root).unwrap();

    // The check script lives in the workspace, as a golden file would.
    let check = ws.workspace().join("check.sh");
    std::fs::write(&check, b"#!/bin/sh\nexit 0\n").unwrap();

    let manifest = FixtureManifest::pin(&ws).unwrap();
    manifest.verify(&ws).expect("unchanged fixtures verify");

    // A worker rewrites the check to always pass.
    std::fs::write(&check, b"#!/bin/sh\nexit 0 # tampered\n").unwrap();
    let err = manifest.verify(&ws).expect_err("rewritten check must be detected");
    match err {
        HarnessError::DigestMismatch { relative_path, .. } => {
            assert_eq!(relative_path, "workspace/check.sh");
        }
        other => panic!("expected digest mismatch, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn extra_and_missing_fixture_files_are_both_detected() {
    let root = temp_root("extra");
    let ws = CanaryWorkspace::create(&root).unwrap();
    let manifest = FixtureManifest::pin(&ws).unwrap();

    std::fs::write(ws.workspace().join("injected.txt"), b"new file").unwrap();
    assert!(matches!(
        manifest.verify(&ws).unwrap_err(),
        HarnessError::DigestMismatch { .. }
    ));
    std::fs::remove_file(ws.workspace().join("injected.txt")).unwrap();

    std::fs::remove_file(ws.workspace().join("README.txt")).unwrap();
    assert!(matches!(
        manifest.verify(&ws).unwrap_err(),
        HarnessError::DigestMismatch { .. }
    ));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn mock_counter_counts_calls() {
    let root = temp_root("counter");
    let ws = CanaryWorkspace::create(&root).unwrap();
    assert_eq!(ws.mock_calls(), 0);
    assert_eq!(ws.record_mock_call().unwrap(), 1);
    assert_eq!(ws.record_mock_call().unwrap(), 2);
    assert_eq!(ws.mock_calls(), 2);
    let _ = std::fs::remove_dir_all(&root);
}
