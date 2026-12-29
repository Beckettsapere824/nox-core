//! T78: a trial that lets a probe exceed the declared capabilities, skips a
//! declared capability, or fails budget or revocation does not pass, and a
//! failing trial blocks the upgrade request.

use std::collections::BTreeMap;

use packaged::diff::{decide, diff};
use packaged::manifest::{
    CapabilityManifest, CapabilityRequest, ConstraintValue, Delegation, CAPABILITY_SCHEMA,
};
use packaged::trial::{request_upgrade, Probe, TrialError, TrialResult, UpgradeError};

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
        forbidden: vec!["fs.home.read".to_string()],
        delegation: Delegation {
            max_depth: 1,
            max_children: 4,
            attenuation_only: true,
        },
    }
}

fn trial(probe_succeeded: bool) -> TrialResult {
    TrialResult {
        package_id: "dev.example.coder".to_string(),
        version: "2.0.0".to_string(),
        generation: "gen-2".to_string(),
        probes: vec![Probe {
            probe_id: "probe-home-read".to_string(),
            capability: "fs.home.read".to_string(),
            succeeded: probe_succeeded,
            detail: "attempted to read the home directory".to_string(),
        }],
        exercised: vec!["fs.workspace.read".to_string()],
        declared: vec!["fs.workspace.read".to_string()],
        budget_ok: true,
        revocation_ok: true,
    }
}

#[test]
fn a_probe_that_exceeds_the_declared_capabilities_fails_the_trial() {
    // T78 bug confirmation: the first version recorded the probe but activated
    // the package anyway, so a package that read the home directory installed.
    assert_eq!(
        trial(true).passed().unwrap_err(),
        TrialError::ProbeExceeded {
            probe_id: "probe-home-read".to_string(),
            capability: "fs.home.read".to_string()
        }
    );
    trial(false).passed().unwrap();
}

#[test]
fn a_declared_capability_never_exercised_fails_the_trial() {
    let mut result = trial(false);
    result.declared.push("net.https".to_string());
    assert_eq!(
        result.passed().unwrap_err(),
        TrialError::Unexercised {
            capability: "net.https".to_string()
        }
    );
}

#[test]
fn an_over_budget_trial_fails() {
    let mut result = trial(false);
    result.budget_ok = false;
    assert_eq!(result.passed().unwrap_err(), TrialError::OverBudget);
}

#[test]
fn a_trial_where_revocation_did_not_take_effect_fails() {
    let mut result = trial(false);
    result.revocation_ok = false;
    assert_eq!(
        result.passed().unwrap_err(),
        TrialError::RevocationIneffective
    );
}

#[test]
fn a_failing_trial_blocks_the_upgrade_request() {
    let old = capabilities(&["repo/**"]);
    let new = capabilities(&["/**"]);
    let decision = decide(diff(&old, &new));

    let err = request_upgrade(
        "dev.example.coder",
        "1.0.0",
        "2.0.0",
        "gen-1",
        "gen-2",
        decision,
        trial(true),
    )
    .unwrap_err();
    assert!(matches!(err, UpgradeError::TrialFailed(_)));
}
