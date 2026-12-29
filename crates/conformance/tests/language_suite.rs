//! T41 language conformance suite.
//!
//! End to end over the four design programs: parse → typecheck → effect check →
//! IR → Cedar bundle → enforcement profile, plus a negative set that must be
//! rejected at a named stage. If any negative is accepted, the suite fails.

use nox_enforce::compile as compile_profile;
use nox_lang::diagnostics::Severity;
use nox_lang::ir::validate;
use nox_lang::{compile_ir, effects::check_module as check_effects, parse, typecheck};
use nox_policy::{compile as compile_policy, verify_bundle};

const GOOD: [(&str, &str); 4] = [
    ("fix_issue", include_str!("../../nox-lang/tests/fixtures/fix_issue.nox")),
    ("triage_mail", include_str!("../../nox-lang/tests/fixtures/triage_mail.nox")),
    ("install_skill", include_str!("../../nox-lang/tests/fixtures/install_skill.nox")),
    ("revoke_worker", include_str!("../../nox-lang/tests/fixtures/revoke_worker.nox")),
];

#[derive(Debug)]
struct Pipeline {
    ir: nox_lang::Ir,
    profile: nox_enforce::EnforcementProfile,
}

fn run_pipeline(source: &str) -> Result<Pipeline, String> {
    let module = parse(source).map_err(|e| format!("parse:{}:{}", e.code, e.message))?;

    let type_diags = typecheck(&module);
    if type_diags.has_errors() {
        let codes: Vec<_> = type_diags
            .items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.code.clone())
            .collect();
        return Err(format!("type:{}", codes.join(",")));
    }

    let effect_diags = check_effects(&module);
    if effect_diags.has_errors() {
        let codes: Vec<_> = effect_diags
            .items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.code.clone())
            .collect();
        return Err(format!("effect:{}", codes.join(",")));
    }

    let ir = compile_ir(&module);
    validate(&ir).map_err(|e| format!("ir:{e:?}"))?;

    let profile = compile_profile(&ir, 0).map_err(|e| format!("profile:{e:?}"))?;
    let bundle = compile_policy(&ir, 0).map_err(|e| format!("policy:{e:?}"))?;
    verify_bundle(&bundle).map_err(|e| format!("bundle:{e:?}"))?;

    Ok(Pipeline { ir, profile })
}

#[test]
fn all_four_examples_pass_the_whole_pipeline() {
    for (name, source) in GOOD {
        let p = run_pipeline(source).unwrap_or_else(|e| panic!("{name} failed: {e}"));
        assert_eq!(p.ir.schema_version, nox_lang::IR_SCHEMA_VERSION);
        assert!(
            !p.profile.digest.is_empty(),
            "{name} must produce a profile digest"
        );
        // The profile must never grant a writable home.
        for grant in &p.profile.paths {
            assert!(
                !(grant.write && (grant.path.contains("home") || grant.path.starts_with('/'))),
                "{name} must not grant a writable absolute or home path: {:?}",
                grant
            );
        }
    }
}

#[test]
fn negative_set_is_rejected_at_the_named_stage() {
    // Each case names the stage that must catch it.
    let cases: [(&str, &str, &str); 6] = [
        (
            "missing brace",
            "language nox 0.1;\nprogram P() -> Unit { return;\n",
            "parse",
        ),
        (
            "undeclared effect",
            "language nox 0.1;\nprogram P() -> Unit effects { Model } {\n  perform Net.connect(host\"x\");\n  return;\n}\n",
            "effect",
        ),
        (
            "affine copy",
            "language nox 0.1;\nprogram P() -> Unit effects { Audit } {\n  let c: Capability = perform Cap.request(\"x\");\n  revoke(c);\n  revoke(c);\n  return;\n}\n",
            "type",
        ),
        (
            "artifact as evidence",
            "language nox 0.1;\nprogram P() -> Evidence effects { Tool } {\n  let a: Artifact = perform Tool.produce();\n  return a;\n}\n",
            "type",
        ),
        (
            "unbounded loop",
            "language nox 0.1;\nprogram P() -> Unit {\n  let f = true;\n  while f {\n    let y = 1;\n  }\n  return;\n}\n",
            "type",
        ),
        (
            "declared type mismatch",
            "language nox 0.1;\nprogram P() -> Unit {\n  let x: Int = \"s\";\n  return;\n}\n",
            "type",
        ),
    ];

    for (name, source, expected_stage) in cases {
        match run_pipeline(source) {
            Ok(_) => panic!("{name} must be rejected at stage {expected_stage}, but passed"),
            Err(err) => {
                let stage = err.split(':').next().unwrap_or("");
                assert_eq!(
                    stage, expected_stage,
                    "{name} was rejected at {stage}, expected {expected_stage}: {err}"
                );
            }
        }
    }
}

#[test]
fn diagnostics_are_stable_for_the_same_input() {
    let bad = "language nox 0.1;\nprogram P(a: Int -> Unit { return; }\n";
    let first = run_pipeline(bad).unwrap_err();
    let second = run_pipeline(bad).unwrap_err();
    assert_eq!(first, second, "same input must give the same diagnostic");

    // And the rendered text is byte-identical too.
    let module = parse(bad).unwrap_err();
    let d1 = nox_lang::Diagnostic::error(module.code, module.message.clone(), module.span)
        .render(bad, "bad.nox");
    let module2 = parse(bad).unwrap_err();
    let d2 = nox_lang::Diagnostic::error(module2.code, module2.message, module2.span)
        .render(bad, "bad.nox");
    assert_eq!(d1, d2);
}

#[test]
fn a_capability_widening_fixture_is_refused_by_inclusion() {
    // A spawn whose child asks for a wider path than the parent grants.
    use nox_lang::capability::{includes, Capability, Constraint};
    let parent = Capability::new(
        "fs.write",
        vec!["write".to_string()],
        vec![Constraint::Path("repo/src/**".to_string())],
    );
    let child = Capability::new(
        "fs.write",
        vec!["write".to_string()],
        vec![Constraint::Path("/**".to_string())],
    );
    let err = includes(&parent, &child).expect_err("widening must be refused");
    assert_eq!(err.dimension, "path");
}
