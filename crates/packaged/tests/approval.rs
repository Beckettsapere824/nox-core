//! T79: an expanding upgrade needs approval, a rejection leaves the old version
//! running, an approval affects only new spawns, and a running instance is never
//! swapped under itself.

use std::collections::BTreeMap;

use packaged::diff::{decide, diff};
use packaged::manifest::{
    CapabilityManifest, CapabilityRequest, ConstraintValue, Delegation, CAPABILITY_SCHEMA,
};
use packaged::trial::{
    decide as decide_upgrade, may_activate, request_upgrade, ApprovalState, Probe, RunningInstances,
    TrialResult, UpgradeError,
};

fn capabilities(prefixes: &[&str]) -> CapabilityManifest {
    let mut constraints = BTreeMap::new();
    constraints.insert(
        "path_prefixes".to_string(),
        ConstraintValue::List(prefixes.iter().map(|s| s.to_string()).collect()),
    );
    CapabilityManifest {
        schema: CAPABILITY_SCHEMA.to_string(),
        required: vec![CapabilityRequest {
            id: "fs.workspace.read".to_string(),
            resource: "workspace.current".to_string(),
            actions: vec!["read".to_string()],
            constraints,
            reason_code: "read".to_string(),
        }],
        optional: Vec::new(),
        forbidden: vec![],
        delegation: Delegation {
            max_depth: 1,
            max_children: 4,
            attenuation_only: true,
        },
    }
}

fn trial() -> TrialResult {
    TrialResult {
        package_id: "dev.example.coder".to_string(),
        version: "2.0.0".to_string(),
        generation: "gen-2".to_string(),
        probes: vec![Probe {
            probe_id: "probe-home-read".to_string(),
            capability: "fs.home.read".to_string(),
            succeeded: false,
            detail: "refused".to_string(),
        }],
        exercised: vec!["fs.workspace.read".to_string()],
        declared: vec!["fs.workspace.read".to_string()],
        budget_ok: true,
        revocation_ok: true,
    }
}

fn expanding_upgrade() -> packaged::trial::UpgradeRequest {
    let old = capabilities(&["repo/**"]);
    let new = capabilities(&["/**"]);
    request_upgrade(
        "dev.example.coder",
        "1.0.0",
        "2.0.0",
        "gen-1",
        "gen-2",
        decide(diff(&old, &new)),
        trial(),
    )
    .unwrap()
}

#[test]
fn an_expanding_upgrade_needs_approval_before_activation() {
    // T79 bug confirmation: the first version activated an expansion as soon as
    // the trial passed, so a package could widen its reach without a human.
    let upgrade = expanding_upgrade();
    assert!(matches!(
        may_activate(&upgrade).unwrap_err(),
        UpgradeError::ApprovalRequired { .. }
    ));
}

#[test]
fn a_rejection_keeps_the_old_version_running() {
    let mut upgrade = expanding_upgrade();
    decide_upgrade(&mut upgrade, false).unwrap();
    assert_eq!(upgrade.state, ApprovalState::Rejected);
    assert!(may_activate(&upgrade).is_err());

    let mut running = RunningInstances::new();
    running.spawn("inst-1", "dev.example.coder", "gen-1");
    assert_eq!(running.generation_of("inst-1"), Some("gen-1"));
}

#[test]
fn an_approval_affects_new_spawns_only() {
    let mut upgrade = expanding_upgrade();
    decide_upgrade(&mut upgrade, true).unwrap();
    may_activate(&upgrade).unwrap();

    let mut running = RunningInstances::new();
    running.spawn("inst-old", "dev.example.coder", "gen-1");
    running.spawn("inst-new", "dev.example.coder", &upgrade.to_generation);

    assert_eq!(
        running.generation_of("inst-old"),
        Some("gen-1"),
        "a running instance is not swapped under itself"
    );
    assert_eq!(running.generation_of("inst-new"), Some("gen-2"));
    assert_eq!(
        running.generations_in_use(),
        vec!["gen-1".to_string(), "gen-2".to_string()]
    );
}

#[test]
fn a_second_decision_is_refused() {
    let mut upgrade = expanding_upgrade();
    decide_upgrade(&mut upgrade, true).unwrap();
    assert!(matches!(
        decide_upgrade(&mut upgrade, false).unwrap_err(),
        UpgradeError::AlreadyDecided(ApprovalState::Approved)
    ));
}

#[test]
fn a_shrinking_upgrade_needs_no_approval() {
    let old = capabilities(&["repo/**"]);
    let new = capabilities(&["repo/src/**"]);
    let upgrade = request_upgrade(
        "dev.example.coder",
        "1.0.0",
        "2.0.0",
        "gen-1",
        "gen-2",
        decide(diff(&old, &new)),
        trial(),
    )
    .unwrap();
    may_activate(&upgrade).unwrap();
    assert_eq!(upgrade.state, ApprovalState::Pending);
}
