use crate::capability::{
    includes, path_subset, random_pair, Capability, Constraint, InclusionError,
};

fn cap(path: &str) -> Capability {
    Capability::new(
        "fs.write",
        vec!["write".to_string()],
        vec![Constraint::Path(path.to_string())],
    )
}

#[test]
fn wildcard_path_amplification_is_refused_with_a_witness() {
    // T36 bug confirmation: `repo/** -> /**` used to be judged a subset.
    let parent = cap("repo/**");
    let child = cap("/**");
    let err = includes(&parent, &child).expect_err("widening must be refused");
    assert_eq!(err.dimension, "path");
    assert_eq!(err.child, "/**");
    assert_eq!(err.parent, "repo/**");
    assert!(
        err.witness().contains("/**") && err.witness().contains("repo/**"),
        "witness must name both sides: {}",
        err.witness()
    );
}

#[test]
fn narrowing_path_is_accepted() {
    assert!(includes(&cap("repo/**"), &cap("repo/src/**")).is_ok());
    assert!(includes(&cap("repo/**"), &cap("repo/src/auth/**")).is_ok());
    assert!(includes(&cap("repo/src/**"), &cap("repo/src/auth/**")).is_ok());
}

#[test]
fn sibling_directories_are_not_subsets() {
    assert!(includes(&cap("repo/src/**"), &cap("repo/tests/**")).is_err());
}

#[test]
fn segment_boundary_is_respected() {
    // `repo2/x` must not be under `repo/**`, `repo/x` must be.
    assert!(!path_subset("repo2/x", "repo/**"));
    assert!(path_subset("repo/x", "repo/**"));
    assert!(path_subset("repo", "repo/**"));
    assert!(path_subset("repo/a/b", "repo/**"));
    // A literal parent admits only itself.
    assert!(path_subset("repo/x", "repo/x"));
    assert!(!path_subset("repo/y", "repo/x"));
}

#[test]
fn glob_wider_than_literal_is_refused() {
    assert!(!path_subset("repo/**", "repo/src/x.rs"));
}

#[test]
fn host_wildcards_only_cover_their_own_suffix() {
    let parent = Capability::new(
        "net.connect",
        vec!["connect".to_string()],
        vec![Constraint::Host("*.example.com".to_string())],
    );
    let ok = Capability::new(
        "net.connect",
        vec!["connect".to_string()],
        vec![Constraint::Host("api.example.com".to_string())],
    );
    let bad = Capability::new(
        "net.connect",
        vec!["connect".to_string()],
        vec![Constraint::Host("evilexample.com".to_string())],
    );
    assert!(includes(&parent, &ok).is_ok());
    assert!(includes(&parent, &bad).is_err());
}

#[test]
fn numeric_dimensions_only_shrink() {
    let parent = Capability::new(
        "spend",
        vec!["spend".to_string()],
        vec![
            Constraint::Money {
                limit: 500,
                unit: "usd".to_string(),
            },
            Constraint::Depth(3),
        ],
    );
    let smaller = Capability::new(
        "spend",
        vec!["spend".to_string()],
        vec![
            Constraint::Money {
                limit: 200,
                unit: "usd".to_string(),
            },
            Constraint::Depth(1),
        ],
    );
    let bigger = Capability::new(
        "spend",
        vec!["spend".to_string()],
        vec![
            Constraint::Money {
                limit: 800,
                unit: "usd".to_string(),
            },
            Constraint::Depth(1),
        ],
    );
    assert!(includes(&parent, &smaller).is_ok());
    assert!(includes(&parent, &bigger).is_err());
}

#[test]
fn attenuate_refuses_to_widen_and_names_the_dimension() {
    let parent = cap("repo/src/**");
    let err: InclusionError = parent
        .attenuate(vec![Constraint::Path("/**".to_string())])
        .expect_err("widening attenuation");
    assert_eq!(err.dimension, "path");

    let narrowed = parent
        .attenuate(vec![Constraint::Path("repo/src/auth/**".to_string())])
        .expect("narrowing attenuation");
    assert!(includes(&parent, &narrowed).is_ok());
}

#[test]
fn a_new_dimension_is_amplification() {
    let parent = cap("repo/**");
    let child = Capability::new(
        "fs.write",
        vec!["write".to_string()],
        vec![
            Constraint::Path("repo/src/**".to_string()),
            Constraint::Host("api.example.com".to_string()),
        ],
    );
    let err = includes(&parent, &child).expect_err("new dimension must be refused");
    assert_eq!(err.dimension, "host");
    assert_eq!(err.parent, "<absent>");
}

#[test]
fn action_must_be_covered() {
    let parent = Capability::new(
        "fs",
        vec!["read".to_string()],
        vec![Constraint::Path("repo/**".to_string())],
    );
    let child = Capability::new(
        "fs",
        vec!["read".to_string(), "write".to_string()],
        vec![Constraint::Path("repo/**".to_string())],
    );
    assert!(includes(&parent, &child).is_err());
}

/// Property test: the aggregate verdict must equal the per-dimension verdict.
#[test]
fn property_inclusion_agrees_with_per_dimension_subset() {
    for seed in 1..2000u64 {
        let (parent, child) = random_pair(seed);
        let expected = parent
            .constraints
            .iter()
            .all(|pc| {
                child
                    .constraints
                    .iter()
                    .find(|cc| std::mem::discriminant(*cc) == std::mem::discriminant(pc))
                    .map(|cc| match (cc, pc) {
                        (Constraint::Path(c), Constraint::Path(p)) => path_subset(c, p),
                        (Constraint::Host(c), Constraint::Host(p)) => {
                            p == "*" || c == p || (p.starts_with("*.") && c.ends_with(&p[1..]))
                        }
                        _ => false,
                    })
                    .unwrap_or(true)
            })
            && child.constraints.iter().all(|cc| {
                parent
                    .constraints
                    .iter()
                    .any(|pc| std::mem::discriminant(pc) == std::mem::discriminant(cc))
            });

        let actual = includes(&parent, &child).is_ok();
        assert_eq!(
            actual, expected,
            "seed {seed}: aggregate {actual} disagreed with per-dimension {expected}; parent={:?} child={:?}",
            parent.constraints, child.constraints
        );
    }
}
