//! T77: a wildcard path expansion is an expansion with a concrete
//! counterexample, a narrower path is a shrink, and a new capability or action
//! is an expansion.

use std::collections::BTreeMap;

use packaged::diff::{decide, diff, Verdict};
use packaged::manifest::{
    CapabilityManifest, CapabilityRequest, ConstraintValue, Delegation, CAPABILITY_SCHEMA,
};

fn capabilities(required: Vec<CapabilityRequest>) -> CapabilityManifest {
    CapabilityManifest {
        schema: CAPABILITY_SCHEMA.to_string(),
        required,
        optional: Vec::new(),
        forbidden: vec![],
        delegation: Delegation {
            max_depth: 1,
            max_children: 4,
            attenuation_only: true,
        },
    }
}

fn request(id: &str, resource: &str, prefixes: &[&str]) -> CapabilityRequest {
    let mut constraints = BTreeMap::new();
    if !prefixes.is_empty() {
        constraints.insert(
            "path_prefixes".to_string(),
            ConstraintValue::List(prefixes.iter().map(|s| s.to_string()).collect()),
        );
    }
    CapabilityRequest {
        id: id.to_string(),
        resource: resource.to_string(),
        actions: vec!["read".to_string()],
        constraints,
        reason_code: "read".to_string(),
    }
}

#[test]
fn a_wildcard_path_expansion_is_an_expansion_not_an_equality() {
    // T77 bug confirmation: the first diff compared path prefixes as strings, so
    // `repo/**` widening to `/**` compared equal.
    let old = capabilities(vec![request(
        "fs.workspace.read",
        "workspace.current",
        &["repo/**"],
    )]);
    let new = capabilities(vec![request(
        "fs.workspace.read",
        "workspace.current",
        &["/**"],
    )]);

    let result = diff(&old, &new);
    assert_eq!(result.verdict, Verdict::Expand);
    assert_eq!(result.expansions.len(), 1);
    assert!(
        result.expansions[0].witness.contains("/**"),
        "the witness names the widening: {}",
        result.expansions[0].witness
    );
    assert!(decide(result).requires_approval);
}

#[test]
fn a_narrower_path_is_a_shrink_and_installs_automatically() {
    let old = capabilities(vec![request(
        "fs.workspace.read",
        "workspace.current",
        &["repo/**"],
    )]);
    let new = capabilities(vec![request(
        "fs.workspace.read",
        "workspace.current",
        &["repo/src/**"],
    )]);
    let result = diff(&old, &new);
    assert_eq!(result.verdict, Verdict::Shrink);
    assert!(!decide(result).requires_approval);
}

#[test]
fn an_identical_manifest_is_equal() {
    let old = capabilities(vec![request(
        "fs.workspace.read",
        "workspace.current",
        &["repo/**"],
    )]);
    let new = old.clone();
    assert_eq!(diff(&old, &new).verdict, Verdict::Equal);
}

#[test]
fn a_new_capability_is_an_expansion() {
    let old = capabilities(vec![request("fs.workspace.read", "workspace.current", &[])]);
    let mut new = old.clone();
    new.required.push(request("net.https", "docs.example", &[]));
    let result = diff(&old, &new);
    assert_eq!(result.verdict, Verdict::Expand);
    assert_eq!(result.expansions[0].capability, "net.https");
}

#[test]
fn a_new_action_on_an_existing_capability_is_an_expansion() {
    let old = capabilities(vec![request("fs.workspace.read", "workspace.current", &[])]);
    let mut new = old.clone();
    new.required[0].actions.push("write".to_string());
    let result = diff(&old, &new);
    assert_eq!(result.verdict, Verdict::Expand);
    assert!(result.expansions[0].witness.contains("write"));
}

#[test]
fn a_raised_numeric_ceiling_is_an_expansion() {
    let mut old = capabilities(vec![request("tool.exec", "tool.cargo-test", &[])]);
    old.required[0]
        .constraints
        .insert("timeout_sec_max".to_string(), ConstraintValue::Number(600));
    let mut new = old.clone();
    new.required[0]
        .constraints
        .insert("timeout_sec_max".to_string(), ConstraintValue::Number(3600));

    let result = diff(&old, &new);
    assert_eq!(result.verdict, Verdict::Expand);
    assert!(result.expansions[0].witness.contains("3600"));
}

#[test]
fn a_dropped_capability_is_a_shrink() {
    let old = capabilities(vec![
        request("fs.workspace.read", "workspace.current", &[]),
        request("net.https", "docs.example", &[]),
    ]);
    let new = capabilities(vec![request("fs.workspace.read", "workspace.current", &[])]);
    let result = diff(&old, &new);
    assert_eq!(result.verdict, Verdict::Shrink);
    assert_eq!(result.reductions, vec!["net.https".to_string()]);
}
