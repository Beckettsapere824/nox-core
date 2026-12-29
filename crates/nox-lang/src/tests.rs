use crate::ast::{Expr, Item, Stmt};
use crate::{lex, parse, TokenKind, FILE_SUFFIX};

/// design/02 §11.1 — Thinking spawns Coding to fix an issue.
const EXAMPLE_FIX_ISSUE: &str = r#"
language nox 0.1;
import std.caps as caps;
import std.evidence as evidence;

agent Coder {
  model: code.strong;
  memory: workspace.private;
  budget: { money: 2.00usd, time: 30m };
  restart: one_for_one(max: 2, period: 10m);
  isolation: bubblewrap;
}

program FixIssue(issue: Issue) -> Evidence
  effects { Model, Tool, FS.Read, FS.Write, Spawn, Delegate, Spend, Human }
  requires issue.repo != ""
  ensures result.checks_passed
{
  let plan: Plan = think {
    goal: issue.summary,
    context: [issue.body],
    output: schema Plan { steps: List<Step>, risks: List<String> },
    budget: { money: 0.30usd, time: 3m },
    trust: user_request
  };

  let worker = spawn Coder with caps {
    fs.read(path"repo/**"),
    fs.write(path"repo/src/**"),
    tool.run("cargo test"),
    net.deny
  } budget { money: 1.50usd, time: 20m };

  let result = delegate worker.run(plan) timeout 20m;
  let ev = verify result.artifact with check("cargo test");
  if !ev.checks_passed {
    perform Human.ask("tests failed", ev.summary);
  }
  return ev;
}
"#;

/// design/02 §11.2 — untrusted mail triage.
const EXAMPLE_TRIAGE_MAIL: &str = r#"
language nox 0.1;

program TriageMail(mail: Untrusted<Mail>) -> Summary
  effects { Model, Memory.Write }
{
  let parsed: Structured<MailFacts> = perform Model.parse(
    mail, schema MailFacts { sender: String, topic: String, urgency: Int }
  );
  perform Memory.append(claim_from(parsed));
  return summarize(parsed);
}
"#;

/// design/02 §11.3 — install a skill with bounded capabilities.
const EXAMPLE_INSTALL_SKILL: &str = r#"
language nox 0.1;

program InstallResearchSkill() -> InstalledPackage
  effects { Install, Human, Spend }
{
  let pkg = install oci"ghcr.io/noesyx/research@sha256:abc" with caps {
    fs.read(path"workspace/**"),
    net.connect(host"api.example.com"),
    model.call(tier: mid)
  };
  return pkg;
}
"#;

/// design/02 §11.4 — revoke and compensate.
const EXAMPLE_REVOKE: &str = r#"
language nox 0.1;

program RevokeWorker(worker: AgentInstance) -> Unit
  effects { Tool, Memory.Write }
{
  revoke(worker.caps);
  let pending = perform Tool.list_pending(worker.id);
  for action in pending max 100 {
    perform Tool.compensate(action.id);
  }
  perform Memory.append(audit_record(worker.id, "revoked"));
}
"#;

#[test]
fn all_four_design_examples_parse() {
    for (name, source) in [
        ("FixIssue", EXAMPLE_FIX_ISSUE),
        ("TriageMail", EXAMPLE_TRIAGE_MAIL),
        ("InstallResearchSkill", EXAMPLE_INSTALL_SKILL),
        ("RevokeWorker", EXAMPLE_REVOKE),
    ] {
        let module = parse(source).unwrap_or_else(|e| panic!("{name} failed to parse: {e:?}"));
        assert_eq!(module.version, "0.1", "{name} version");
        assert!(!module.items.is_empty(), "{name} has items");
    }
}

#[test]
fn fix_issue_ast_keeps_the_expected_shape() {
    let module = parse(EXAMPLE_FIX_ISSUE).unwrap();
    let program = module
        .items
        .iter()
        .find_map(|i| match i {
            Item::Program(p) => Some(p),
            _ => None,
        })
        .expect("program");

    assert_eq!(program.name, "FixIssue");
    assert_eq!(program.params.len(), 1);
    assert_eq!(program.params[0].name, "issue");
    assert_eq!(program.ret.display(), "Evidence");
    assert!(program.effects.contains(&"Model".to_string()));
    assert!(program.effects.contains(&"FS.Write".to_string()));
    assert!(program.requires.is_some());
    assert!(program.ensures.is_some());

    // First statement is the think gap with a schema output.
    let first = &program.body.statements[0];
    match first {
        Stmt::Let { name, value, .. } => {
            assert_eq!(name, "plan");
            match value {
                Expr::Think { fields, .. } => {
                    assert!(fields.iter().any(|f| f.name == "goal"));
                    assert!(fields.iter().any(|f| f.name == "output"));
                }
                other => panic!("expected think, got {other:?}"),
            }
        }
        other => panic!("expected let, got {other:?}"),
    }

    // A spawn with caps and budget exists.
    let spawn = program.body.statements.iter().find_map(|s| match s {
        Stmt::Let {
            value: Expr::Spawn { agent, caps, budget, .. },
            ..
        } => Some((agent.clone(), caps.len(), budget.is_some())),
        _ => None,
    });
    let (agent, cap_count, has_budget) = spawn.expect("spawn statement");
    assert_eq!(agent, "Coder");
    assert_eq!(cap_count, 4);
    assert!(has_budget);

    // A delegate with a timeout exists.
    let delegate = program.body.statements.iter().any(|s| {
        matches!(
            s,
            Stmt::Let {
                value: Expr::Delegate { timeout: Some(_), .. },
                ..
            }
        )
    });
    assert!(delegate, "delegate with timeout must parse");

    // The block ends with `return ev;`, not a tail expression.
    assert!(program.body.tail.is_none());
    assert!(matches!(
        program.body.statements.last(),
        Some(Stmt::Return { .. })
    ));
}

#[test]
fn spans_point_at_the_right_source_text() {
    let source = "language nox 0.1;\nprogram P() -> Unit { return; }\n";
    let module = parse(source).unwrap();
    let program = match &module.items[0] {
        Item::Program(p) => p,
        other => panic!("expected program, got {other:?}"),
    };
    let span = program.span;
    let text = &source[span.start as usize..span.end as usize];
    assert!(text.starts_with("program P()"), "span text was {text:?}");
    assert!(text.ends_with('}'), "span text was {text:?}");

    let (line, col) = span.line_col(source);
    assert_eq!(line, 2);
    assert_eq!(col, 1);
}

#[test]
fn missing_closing_brace_reports_a_clean_diagnostic() {
    // T32 bug confirmation: before the EOF guard this panicked or looped.
    let source = "language nox 0.1;\nprogram P() -> Unit {\n  return;\n";
    let err = parse(source).expect_err("missing brace must be an error");
    assert_eq!(err.code, "AT1020");
    assert!(err.message.contains("missing"), "message was {}", err.message);
    assert!(err.span.start < source.len() as u32);
}

#[test]
fn missing_closing_paren_reports_a_diagnostic_not_a_panic() {
    let source = "language nox 0.1;\nprogram P(a: Int -> Unit { return; }\n";
    let err = parse(source).expect_err("bad params must be an error");
    assert!(
        err.code == "AT1010" || err.code == "AT1012",
        "unexpected code {}",
        err.code
    );
}

#[test]
fn unterminated_string_is_a_lex_error_with_a_span() {
    let source = "language nox 0.1;\nprogram P() -> Unit { let x = \"abc; }\n";
    let err = lex(source).expect_err("unterminated string must fail");
    assert_eq!(err.code, "AT1003");
    assert!(!err.span.is_empty());
}

#[test]
fn numbers_keep_their_units() {
    let tokens = lex("2.00usd 30m 128k_tokens 512MiB 10s").unwrap();
    let units: Vec<Option<String>> = tokens
        .iter()
        .filter_map(|t| match &t.kind {
            TokenKind::Number { unit, .. } => Some(unit.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        units,
        vec![
            Some("usd".to_string()),
            Some("m".to_string()),
            Some("k_tokens".to_string()),
            Some("MiB".to_string()),
            Some("s".to_string())
        ]
    );
}

#[test]
fn prefixed_literals_keep_prefix_and_body() {
    let tokens = lex(r#"path"repo/src/**" host"api.example.com" sha256"abc""#).unwrap();
    let found: Vec<_> = tokens
        .iter()
        .filter_map(|t| match &t.kind {
            TokenKind::Prefixed { prefix, body } => Some((prefix.clone(), body.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(found[0], ("path".to_string(), "repo/src/**".to_string()));
    assert_eq!(found[1], ("host".to_string(), "api.example.com".to_string()));
    assert_eq!(found[2], ("sha256".to_string(), "abc".to_string()));
}

#[test]
fn file_suffix_is_nox() {
    assert_eq!(FILE_SUFFIX, ".nox");
}
