use crate::diagnostics::Severity;
use crate::effects::{check_module, EFFECTS};
use crate::parse;

fn error_codes(source: &str) -> Vec<String> {
    let module = parse(source).unwrap_or_else(|e| panic!("parse failed: {e:?}"));
    check_module(&module)
        .items
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| d.code.clone())
        .collect()
}

#[test]
fn undeclared_net_is_rejected() {
    // T35 bug confirmation: before the walker, a call reached through a
    // helper name slipped past. It must now be AT4001.
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Model } {
  perform Net.connect(host"api.example.com");
  return;
}
"#;
    let codes = error_codes(source);
    assert!(
        codes.contains(&"AT4001".to_string()),
        "undeclared Net must be rejected, got {codes:?}"
    );
}

#[test]
fn declared_net_is_accepted() {
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Net } {
  perform Net.connect(host"api.example.com");
  return;
}
"#;
    assert!(error_codes(source).is_empty());
}

#[test]
fn effect_inside_nested_block_is_seen() {
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Model } {
  let flag = true;
  if flag {
    let r = perform Net.fetch("https://example.com");
    let y = r;
  }
  return;
}
"#;
    let codes = error_codes(source);
    assert!(
        codes.contains(&"AT4001".to_string()),
        "nested Net must be found, got {codes:?}"
    );
}

#[test]
fn effect_through_a_list_or_record_argument_is_seen() {
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Model } {
  let plan = think {
    context: [perform FS.read(path"repo/a")],
    goal: "x"
  };
  return;
}
"#;
    let codes = error_codes(source);
    assert!(
        codes.contains(&"AT4001".to_string()),
        "FS.Read inside a think context must be found, got {codes:?}"
    );
}

#[test]
fn fs_read_and_write_are_distinct() {
    let read_only = r#"
language nox 0.1;
program P() -> Unit effects { FS.Read } {
  perform FS.write(path"repo/a", "x");
  return;
}
"#;
    let codes = error_codes(read_only);
    assert!(
        codes.contains(&"AT4001".to_string()),
        "FS.Write must not be covered by FS.Read, got {codes:?}"
    );

    let both = r#"
language nox 0.1;
program P() -> Unit effects { FS.Read, FS.Write } {
  perform FS.write(path"repo/a", "x");
  return;
}
"#;
    assert!(error_codes(both).is_empty());
}

#[test]
fn memory_family_covers_its_members() {
    let source = r#"
language nox 0.1;
program P() -> Unit effects { Memory } {
  perform Memory.append("x");
  perform Memory.query("y");
  return;
}
"#;
    assert!(error_codes(source).is_empty());
}

#[test]
fn four_design_examples_declare_all_their_effects() {
    for source in [
        include_str!("../../tests/fixtures/fix_issue.nox"),
        include_str!("../../tests/fixtures/triage_mail.nox"),
        include_str!("../../tests/fixtures/install_skill.nox"),
        include_str!("../../tests/fixtures/revoke_worker.nox"),
    ] {
        let module = parse(source).unwrap_or_else(|e| panic!("parse failed: {e:?}"));
        let diags = check_module(&module);
        assert!(
            !diags.has_errors(),
            "design example must declare its effects: {:?}",
            diags.items
        );
    }
}

#[test]
fn catalog_covers_the_design_effect_list() {
    for required in [
        "Model",
        "Tool",
        "FS.Read",
        "FS.Write",
        "Net",
        "Spawn",
        "Human",
        "Spend",
        "Audit",
    ] {
        assert!(EFFECTS.contains(&required), "missing effect {required}");
    }
}
