use crate::ir::{compile, from_json, to_json, validate, Ir, IrError, IrExpr, IrStmt, IR_SCHEMA_VERSION};
use crate::parse;

fn ir_of(source: &str) -> Ir {
    let module = parse(source).unwrap_or_else(|e| panic!("parse failed: {e:?}"));
    compile(&module)
}

#[test]
fn four_examples_compile_to_valid_ir() {
    for source in [
        include_str!("../../tests/fixtures/fix_issue.nox"),
        include_str!("../../tests/fixtures/triage_mail.nox"),
        include_str!("../../tests/fixtures/install_skill.nox"),
        include_str!("../../tests/fixtures/revoke_worker.nox"),
    ] {
        let ir = ir_of(source);
        assert_eq!(ir.schema_version, IR_SCHEMA_VERSION);
        validate(&ir).unwrap_or_else(|e| panic!("IR must validate: {e:?}"));
        let json = to_json(&ir);
        let back = from_json(&json).expect("roundtrip");
        assert_eq!(back.programs.len(), ir.programs.len());
    }
}

#[test]
fn think_becomes_a_gap_node_with_provenance() {
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Model } {
  let plan = think {
    goal: "fix the failing test",
    context: ["repo map"],
    output: schema Plan { steps: List<Step> },
    budget: { money: 0.30usd }
  };
  return;
}
"#;
    let ir = ir_of(source);
    let program = &ir.programs[0];
    let let_stmt = program
        .body
        .statements
        .iter()
        .find_map(|s| match s {
            IrStmt::Let { value, .. } => Some(value),
            _ => None,
        })
        .expect("let");
    match let_stmt {
        IrExpr::Gap {
            prompt_digest,
            output_schema,
            budget,
            ..
        } => {
            assert!(
                prompt_digest.starts_with("sha256:") && prompt_digest != "sha256:unset",
                "gap must carry a prompt digest, got {prompt_digest}"
            );
            assert!(
                output_schema.contains("Plan"),
                "gap must name its output schema, got {output_schema}"
            );
            assert!(!budget.is_empty(), "gap must carry its budget");
        }
        other => panic!("think must lower to a Gap node, got {other:?}"),
    }
}

#[test]
fn tampered_effect_field_is_rejected_on_load() {
    // T38 bug confirmation: changing `effect` in the JSON used to load fine.
    let ir = ir_of(
        r#"
language nox 0.1;
program P() -> Unit effects { FS.Read } {
  perform FS.read(path"repo/a");
  return;
}
"#,
    );
    let mut json: serde_json::Value = serde_json::from_str(&to_json(&ir)).unwrap();
    // Rewrite the perform effect to an unknown value.
    let text = json.to_string().replace("\"FS.Read\"", "\"TotallyMadeUp\"");
    json = serde_json::from_str(&text).unwrap();
    let err = from_json(&json.to_string()).expect_err("tampered effect must be rejected");
    assert!(
        err.contains("UnknownEffect"),
        "expected UnknownEffect, got {err}"
    );
}

#[test]
fn schema_version_mismatch_is_rejected() {
    let ir = ir_of(
        r#"
language nox 0.1;
program P() -> Unit { return; }
"#,
    );
    let mut json: serde_json::Value = serde_json::from_str(&to_json(&ir)).unwrap();
    json["schema_version"] = serde_json::json!(999);
    let err = from_json(&json.to_string()).expect_err("wrong version must be rejected");
    assert!(err.contains("SchemaVersion"), "got {err}");
}

#[test]
fn validate_rejects_a_gap_without_a_prompt_digest() {
    let mut ir = ir_of(
        r#"
language nox 0.1;
program P() -> Unit effects { Model } {
  let x = think { goal: "g", output: schema S { a: Int } };
  return;
}
"#,
    );
    // Strip the digest as a tampered loader would see it.
    if let Some(IrStmt::Let {
        value: IrExpr::Gap { prompt_digest, .. },
        ..
    }) = ir.programs[0].body.statements.first_mut()
    {
        *prompt_digest = "sha256:unset".to_string();
    }
    assert_eq!(validate(&ir).unwrap_err(), IrError::GapMissingProvenance);
}

#[test]
fn capability_requirements_are_carried_in_the_ir() {
    let ir = ir_of(include_str!("../../tests/fixtures/fix_issue.nox"));
    let caps = &ir.programs[0].capabilities;
    assert!(!caps.is_empty(), "spawn capabilities must reach the IR");
    let paths: Vec<_> = caps
        .iter()
        .flat_map(|c| c.constraints.iter())
        .filter(|c| c.dimension == "path")
        .map(|c| c.value.as_str())
        .collect();
    assert!(paths.contains(&"repo/**"), "got {paths:?}");
}

#[test]
fn effects_are_normalised_in_the_ir() {
    let ir = ir_of(
        r#"
language nox 0.1;
program P() -> Unit effects { Model, Model, FS.Read } {
  return;
}
"#,
    );
    assert_eq!(
        ir.programs[0].effects,
        vec!["Model".to_string(), "FS.Read".to_string()]
    );
}
