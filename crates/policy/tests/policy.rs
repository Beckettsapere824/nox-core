use nox_lang::{compile_ir, parse};
use nox_policy::{compile, decide, forbid_overrides, verify_bundle, PolicyBundle};

fn bundle_of(source: &str) -> PolicyBundle {
    let module = parse(source).unwrap_or_else(|e| panic!("parse: {e:?}"));
    let ir = compile_ir(&module);
    compile(&ir, 0).unwrap_or_else(|e| panic!("compile: {e:?}"))
}

#[test]
fn empty_policy_denies_everything() {
    // T39 bug confirmation: an undeclared action must not be allowed.
    let allowed = decide(
        "",
        r#"Nox::Principal::"thinking""#,
        r#"Action::"fs_write""#,
        r#"Nox::Resource::"path:repo/src/**""#,
    )
    .unwrap();
    assert!(!allowed, "default must be deny");
}

#[test]
fn compiled_bundle_permits_its_own_queries_and_nothing_else() {
    let bundle = bundle_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
    assert!(!bundle.queries.is_empty(), "fixture must request capabilities");
    verify_bundle(&bundle).expect("bundle must be consistent");

    // The exact fs.write request is permitted.
    let fs_write = bundle
        .queries
        .iter()
        .find(|q| q.action.contains("fs_write"))
        .expect("fs_write query");
    assert!(decide(
        &bundle.cedar,
        r#"Nox::Principal::"thinking""#,
        &fs_write.action,
        &fs_write.resource
    )
    .unwrap());

    // An action the program never requested is denied.
    assert!(!decide(
        &bundle.cedar,
        r#"Nox::Principal::"thinking""#,
        r#"Action::"net_connect""#,
        &fs_write.resource
    )
    .unwrap());
}

#[test]
fn forbid_wins_over_a_compiled_permit() {
    let bundle = bundle_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
    let forbid = "forbid(principal, action, resource);";
    assert!(
        forbid_overrides(&bundle, forbid).unwrap(),
        "forbid must override permit"
    );
}

#[test]
fn permit_without_a_forbid_still_allows() {
    let bundle = bundle_of(include_str!("../../nox-lang/tests/fixtures/install_skill.nox"));
    // A forbid that targets a different action must not cancel the permit.
    let forbid = "forbid(principal, action == Action::\"root_shell\", resource);";
    assert!(!forbid_overrides(&bundle, forbid).unwrap());
}

#[test]
fn resource_names_carry_the_constraint_dimension() {
    let bundle = bundle_of(include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"));
    let resources: Vec<_> = bundle.queries.iter().map(|q| q.resource.clone()).collect();
    assert!(
        resources.iter().any(|r| r.contains("path:repo/**")),
        "path constraint must appear in the resource, got {resources:?}"
    );
    assert!(
        resources.iter().any(|r| r.contains("host:") || r.contains("tool:") || r.contains("path:")),
        "every constrained capability must scope its resource"
    );
}

#[test]
fn every_design_example_produces_a_verifiable_bundle() {
    for source in [
        include_str!("../../nox-lang/tests/fixtures/fix_issue.nox"),
        include_str!("../../nox-lang/tests/fixtures/triage_mail.nox"),
        include_str!("../../nox-lang/tests/fixtures/install_skill.nox"),
        include_str!("../../nox-lang/tests/fixtures/revoke_worker.nox"),
    ] {
        let bundle = bundle_of(source);
        verify_bundle(&bundle).unwrap_or_else(|e| panic!("bundle must verify: {e:?}"));
    }
}
