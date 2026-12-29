use crate::diagnostics::Severity;
use crate::parse;
use crate::typeck::{check, Ty};

fn errors(source: &str) -> Vec<String> {
    let module = parse(source).unwrap_or_else(|e| panic!("parse failed: {e:?}"));
    check(&module)
        .items
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| d.code.clone())
        .collect()
}

#[test]
fn copying_a_capability_is_rejected() {
    // T34 bug confirmation: before the affine check, the second use of `cap`
    // passed silently. It must now be AT3010.
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Audit } {
  let cap: Capability = perform Cap.request("fs.read");
  let a = revoke(cap);
  let b = revoke(cap);
  return;
}
"#;
    let codes = errors(source);
    assert!(
        codes.contains(&"AT3010".to_string()),
        "second use of an affine capability must be rejected, got {codes:?}"
    );
}

#[test]
fn affine_capability_used_once_is_accepted() {
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Audit } {
  let cap: Capability = perform Cap.request("fs.read");
  revoke(cap);
  return;
}
"#;
    assert!(errors(source).is_empty(), "single use must pass");
}

#[test]
fn artifact_is_not_evidence() {
    let source = r#"
language nox 0.1;
program P() -> Evidence effects { Tool } {
  let a: Artifact = perform Tool.produce();
  return a;
}
"#;
    let codes = errors(source);
    assert!(
        codes.contains(&"AT3009".to_string()),
        "Artifact must not satisfy an Evidence return, got {codes:?}"
    );
}

#[test]
fn verify_produces_evidence() {
    let source = r#"
language nox 0.1;
program P() -> Evidence effects { Tool, Audit } {
  let a: Artifact = perform Tool.produce();
  let ev = verify a with check("cargo test");
  return ev;
}
"#;
    let module = parse(source).unwrap();
    let diags = check(&module);
    assert!(
        !diags.has_errors(),
        "verify must yield Evidence, got {:?}",
        diags.items
    );
}

#[test]
fn declared_type_mismatch_is_reported() {
    let source = r#"
language nox 0.1;
program P() -> Unit {
  let x: Int = "not an int";
  return;
}
"#;
    let codes = errors(source);
    assert!(codes.contains(&"AT3002".to_string()), "got {codes:?}");
}

#[test]
fn declared_artifact_does_not_accept_a_tool_result() {
    // `Tool.produce` is an Artifact, so this one is legal and must not error.
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Tool } {
  let a: Artifact = perform Tool.produce();
  return;
}
"#;
    let codes = errors(source);
    assert!(
        !codes.contains(&"AT3002".to_string()),
        "a produced Artifact must satisfy an Artifact binding, got {codes:?}"
    );
}

#[test]
fn a_model_result_is_not_an_artifact() {
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Model } {
  let a: Artifact = perform Model.call("x");
  return;
}
"#;
    let codes = errors(source);
    assert!(
        codes.contains(&"AT3002".to_string()),
        "a model result is not an Artifact, got {codes:?}"
    );
}

#[test]
fn unbounded_while_is_rejected() {
    let source = r#"
language nox 0.1;
program P() -> Unit {
  let flag = true;
  while flag {
    let y = 1;
  }
  return;
}
"#;
    let codes = errors(source);
    assert!(codes.contains(&"AT3006".to_string()), "got {codes:?}");
}

#[test]
fn bounded_while_is_accepted() {
    let source = r#"
language nox 0.1;
program P() -> Unit {
  let flag = true;
  while flag max 10 {
    let y = 1;
  }
  return;
}
"#;
    let codes = errors(source);
    assert!(!codes.contains(&"AT3006".to_string()), "got {codes:?}");
}

#[test]
fn four_design_examples_typecheck_without_errors() {
    for source in [
        include_str!("../../tests/fixtures/fix_issue.nox"),
        include_str!("../../tests/fixtures/triage_mail.nox"),
        include_str!("../../tests/fixtures/install_skill.nox"),
        include_str!("../../tests/fixtures/revoke_worker.nox"),
    ] {
        let module = parse(source).unwrap_or_else(|e| panic!("parse failed: {e:?}"));
        let diags = check(&module);
        assert!(
            !diags.has_errors(),
            "design example must typecheck: {:?}",
            diags.items
        );
    }
}

#[test]
fn affine_types_are_identified() {
    assert!(Ty::Capability.is_affine());
    assert!(Ty::Approval.is_affine());
    assert!(Ty::Session.is_affine());
    assert!(Ty::Budget.is_affine());
    assert!(!Ty::Evidence.is_affine());
    assert!(!Ty::Artifact.is_affine());
}
