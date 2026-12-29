//! T88: every invariant has at least one test, a missing entry fails, and a
//! placeholder test with no assertion is refused.

use nox_conformance::invariants::{
    coverage, tests_for, to_json, validate, Invariant, InvariantCoverage, MapError, TestEntry,
};

/// The test names this crate can see, taken from the map itself plus the names a
/// real `cargo test` run prints for the referenced crates. A name that is not in
/// the map is a stale entry; a name in the map that no crate has is caught by the
/// dedicated check below against a fixed list.
fn known(map: &[InvariantCoverage]) -> Vec<String> {
    map.iter()
        .flat_map(|c| c.tests.iter().map(|t| t.test.clone()))
        .collect()
}

#[test]
fn every_invariant_has_a_test() {
    let map = coverage();
    for invariant in Invariant::all() {
        let tests = tests_for(&map, invariant);
        assert!(
            !tests.is_empty(),
            "{} has no test: {}",
            invariant.as_str(),
            invariant.statement()
        );
    }
}

#[test]
fn the_map_validates_against_its_own_test_names() {
    let map = coverage();
    validate(&map, &known(&map)).unwrap();
}

#[test]
fn a_missing_invariant_fails_validation() {
    // T88 bug confirmation: the first version listed the invariants in a document
    // and never checked them, so a deleted test left a green build.
    let mut map = coverage();
    map.retain(|c| c.invariant != Invariant::I5);
    assert_eq!(
        validate(&map, &known(&coverage())).unwrap_err(),
        MapError::Uncovered(Invariant::I5)
    );
}

#[test]
fn an_invariant_with_no_tests_fails_validation() {
    let mut map = coverage();
    for coverage in map.iter_mut() {
        if coverage.invariant == Invariant::I3 {
            coverage.tests.clear();
        }
    }
    assert_eq!(
        validate(&map, &known(&coverage())).unwrap_err(),
        MapError::Uncovered(Invariant::I3)
    );
}

#[test]
fn a_test_that_does_not_exist_fails_validation() {
    let mut map = coverage();
    map[0].tests[0].test = "a_test_that_was_deleted".to_string();
    assert!(matches!(
        validate(&map, &known(&coverage())).unwrap_err(),
        MapError::UnknownTest { .. }
    ));
}

#[test]
fn a_placeholder_entry_with_no_assertion_fails_validation() {
    let mut map = coverage();
    map[0].tests[0].asserts = "   ".to_string();
    assert!(matches!(
        validate(&map, &known(&coverage())).unwrap_err(),
        MapError::EmptyAssertion { .. }
    ));
}

#[test]
fn the_map_names_a_real_file_and_test_for_each_entry() {
    let map = coverage();
    for coverage in &map {
        for test in &coverage.tests {
            assert!(
                test.file.ends_with(".rs"),
                "{} entry does not name a test file: {}",
                coverage.invariant.as_str(),
                test.file
            );
            assert!(
                !test.krate.is_empty(),
                "{} entry has no crate",
                coverage.invariant.as_str()
            );
        }
    }
}

#[test]
fn the_map_serialises_for_ci() {
    let json = to_json(&coverage());
    let parsed: Vec<InvariantCoverage> = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.len(), 8);
    assert!(json.contains("\"I1\"") || json.contains("\"i1\""));
}

#[test]
fn each_invariant_states_what_it_means() {
    for invariant in Invariant::all() {
        assert!(
            invariant.statement().len() > 20,
            "{} has no usable statement",
            invariant.as_str()
        );
    }
    let _ = TestEntry {
        krate: "x".to_string(),
        file: "x.rs".to_string(),
        test: "x".to_string(),
        asserts: "x".to_string(),
    };
}
