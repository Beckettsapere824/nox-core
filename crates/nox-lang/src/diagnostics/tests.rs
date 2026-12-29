use crate::diagnostics::{code_meaning, Diagnostic, Diagnostics, Severity};
use crate::parser::parse;
use crate::span::Span;

const BAD_PROGRAM: &str = "language nox 0.1;\nprogram P(a: Int -> Unit { return; }\n";

#[test]
fn parser_error_maps_to_a_structured_diagnostic_with_a_span() {
    let err = parse(BAD_PROGRAM).expect_err("bad program");
    let diagnostic = Diagnostic::error(err.code, err.message, err.span);
    let (line, col) = err.span.line_col(BAD_PROGRAM);
    assert_eq!(line, 2, "error is on the second line");
    assert!(col > 1, "column points into the line, got {col}");
    assert!(code_meaning(err.code).is_some(), "code must be documented");
    assert!(diagnostic.to_json().contains(&err.code.to_string()));
}

#[test]
fn rendering_is_byte_identical_across_runs() {
    let span = Span::new(18, 21);
    let d = Diagnostic::error("AT2001", "capability amplification", span)
        .with_related("parent: fs.write(repo/src/**) granted at 2026-12-26T19:00:00Z", None)
        .with_fix("attenuate to repo/src/** or request Human approval")
        .with_audit("cap_request_id=cap_01");

    let first = d.render(BAD_PROGRAM, "fix_issue.nox");
    let second = d.render(BAD_PROGRAM, "fix_issue.nox");
    assert_eq!(first, second, "rendering must be deterministic");
    assert!(first.contains("error[AT2001]"), "code must be printed: {first}");
    assert!(first.contains("--> fix_issue.nox:2:1"), "location must be printed: {first}");
    assert!(first.contains("= fix:"), "fix must be printed: {first}");
    assert!(first.contains("= audit:"), "audit must be printed: {first}");
}

#[test]
fn collection_sorts_by_span_then_code() {
    let mut diags = Diagnostics::new();
    diags.push(Diagnostic::error("AT9", "later", Span::new(30, 32)));
    diags.push(Diagnostic::error("AT8", "earlier", Span::new(5, 7)));
    diags.push(Diagnostic::warning("AT7", "same span", Span::new(5, 7)));
    diags.sort();
    let order: Vec<_> = diags.items.iter().map(|d| d.code.as_str()).collect();
    assert_eq!(order, vec!["AT7", "AT8", "AT9"]);
    assert!(diags.has_errors());
}

#[test]
fn caret_lines_up_with_the_span() {
    // T33 bug confirmation: a span that is off by one shifts the caret. This
    // asserts the caret starts exactly under the first byte of the span.
    let source = "abcdef\nghijkl\n";
    let span = Span::new(7, 9); // "gh"
    let d = Diagnostic::error("ATX", "demo", span);
    let rendered = d.render(source, "x.nox");
    let line_with_caret = rendered
        .lines()
        .find(|l| l.contains('^'))
        .expect("caret line");
    let caret_col = line_with_caret.find('^').unwrap();
    let body_line = rendered
        .lines()
        .find(|l| l.contains("ghijkl"))
        .expect("source line");
    let g_col = body_line.find('g').unwrap();
    assert_eq!(
        caret_col, g_col,
        "caret must sit under the first span byte\n{rendered}"
    );
}

#[test]
fn warnings_do_not_count_as_errors() {
    let mut diags = Diagnostics::new();
    diags.push(Diagnostic::warning("ATW1", "wide capability", Span::new(0, 3)));
    assert!(!diags.has_errors());
    assert_eq!(diags.items[0].severity, Severity::Warning);
}
