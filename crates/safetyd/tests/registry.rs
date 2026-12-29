use nox_lang::capability::{Capability, Constraint};
use safetyd::registry::{path_cap, CapStatus, Registry, RegistryError};

#[test]
fn derived_capability_is_a_per_dimension_subset() {
    let mut reg = Registry::new();
    let root = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/**"),
        2,
    );
    let child = reg
        .derive(
            &root,
            "inst-thinking",
            "p-coding",
            Some("inst-coding"),
            path_cap("fs.write", "repo/src/**"),
        )
        .expect("narrower derivation");
    let record = reg.resolve(&child, "inst-coding").unwrap();
    assert_eq!(record.subject_principal_id, "p-coding");
    assert_eq!(record.delegation_depth_remaining, 1);
    assert!(record.parent_cap_id.is_some());
}

#[test]
fn amplification_is_refused() {
    let mut reg = Registry::new();
    let root = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/src/**"),
        2,
    );
    let err = reg
        .derive(
            &root,
            "inst-thinking",
            "p-coding",
            Some("inst-coding"),
            path_cap("fs.write", "/**"),
        )
        .unwrap_err();
    match err {
        RegistryError::Inclusion(e) => assert_eq!(e.dimension, "path"),
        other => panic!("expected inclusion error, got {other:?}"),
    }
}

#[test]
fn another_instance_cannot_use_a_guessed_handle() {
    // T43 bug confirmation: before subject binding, any instance holding the
    // handle string could use it.
    let mut reg = Registry::new();
    let handle = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.read", "repo/**"),
        1,
    );
    let err = reg.resolve(&handle, "inst-coding").unwrap_err();
    match err {
        RegistryError::HandleNotBoundToSubject { bound_to, used_by, .. } => {
            assert_eq!(bound_to, "inst-thinking");
            assert_eq!(used_by, "inst-coding");
        }
        other => panic!("expected subject binding error, got {other:?}"),
    }
}

#[test]
fn a_made_up_handle_is_unknown() {
    let reg = Registry::new();
    let fake = safetyd::registry::CapHandle::from_string_for_test(
        "h-00000000000000000000000000000000",
    );
    assert_eq!(
        reg.resolve(&fake, "inst-thinking").unwrap_err(),
        RegistryError::UnknownHandle
    );
}

#[test]
fn handles_do_not_reveal_cap_ids() {
    let mut reg = Registry::new();
    let handle = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.read", "repo/**"),
        1,
    );
    assert!(!handle.as_str().contains("cap-"));
    let record = reg.resolve(&handle, "inst-thinking").unwrap();
    assert_ne!(record.cap_id, handle.as_str());
}

#[test]
fn depth_zero_cannot_delegate() {
    let mut reg = Registry::new();
    let root = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.read", "repo/**"),
        0,
    );
    assert_eq!(
        reg.derive(
            &root,
            "inst-thinking",
            "p-coding",
            Some("inst-coding"),
            path_cap("fs.read", "repo/src/**"),
        )
        .unwrap_err(),
        RegistryError::NoDepthRemaining
    );
}

#[test]
fn subtree_lists_every_descendant() {
    let mut reg = Registry::new();
    let root = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/**"),
        3,
    );
    let child = reg
        .derive(
            &root,
            "inst-thinking",
            "p-coding",
            Some("inst-coding"),
            path_cap("fs.write", "repo/src/**"),
        )
        .unwrap();
    let grandchild = reg
        .derive(
            &child,
            "inst-coding",
            "p-coding",
            Some("inst-coding-2"),
            path_cap("fs.write", "repo/src/auth/**"),
        )
        .unwrap();

    let subtree = reg.subtree(&root);
    assert_eq!(subtree.len(), 3, "root, child and grandchild");
    let ids: Vec<_> = subtree.iter().map(|r| r.cap_id.clone()).collect();
    assert!(ids.contains(&reg.resolve(&grandchild, "inst-coding-2").unwrap().cap_id.clone()));
}

#[test]
fn revoked_status_is_not_usable() {
    let mut reg = Registry::new();
    let handle = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.read", "repo/**"),
        1,
    );
    // Revocation itself lands in T44; this asserts the status gate exists.
    let record = reg.resolve(&handle, "inst-thinking").unwrap();
    assert!(record.status.usable());
    assert!(!CapStatus::Revoked.usable());
    assert!(!CapStatus::Expired.usable());
}

#[test]
fn different_resources_do_not_derive() {
    let mut reg = Registry::new();
    let root = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        Capability::new(
            "fs.read",
            vec!["read".to_string()],
            vec![Constraint::Path("repo/**".to_string())],
        ),
        1,
    );
    let err = reg
        .derive(
            &root,
            "inst-thinking",
            "p-coding",
            Some("inst-coding"),
            Capability::new(
                "net.connect",
                vec!["connect".to_string()],
                vec![Constraint::Host("api.example.com".to_string())],
            ),
        )
        .unwrap_err();
    assert!(matches!(err, RegistryError::Inclusion(_)));
}
