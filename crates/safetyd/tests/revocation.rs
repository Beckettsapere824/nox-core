use nox_lang::capability::{Capability, Constraint};
use safetyd::registry::{path_cap, CapStatus, Registry, RegistryError};

fn root(reg: &mut Registry, depth: u8) -> safetyd::registry::CapHandle {
    reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        path_cap("fs.write", "repo/**"),
        depth,
    )
}

#[test]
fn revoking_a_parent_kills_every_descendant() {
    // T44 bug confirmation: before the status gate, a cached child handle kept
    // resolving after the parent was revoked.
    let mut reg = Registry::new();
    let parent = root(&mut reg, 3);
    let child = reg
        .derive(
            &parent,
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

    // Before revocation all three resolve.
    assert!(reg.resolve(&parent, "inst-thinking").is_ok());
    assert!(reg.resolve(&child, "inst-coding").is_ok());
    assert!(reg.resolve(&grandchild, "inst-coding-2").is_ok());

    let revocation = reg.revoke(&parent).unwrap();
    assert_eq!(revocation.revoked.len(), 3, "root, child and grandchild");

    // After revocation every one of them fails on the next call.
    assert_eq!(
        reg.resolve(&parent, "inst-thinking").unwrap_err(),
        RegistryError::NotUsable(CapStatus::Revoked)
    );
    assert_eq!(
        reg.resolve(&child, "inst-coding").unwrap_err(),
        RegistryError::NotUsable(CapStatus::Revoked)
    );
    assert_eq!(
        reg.resolve(&grandchild, "inst-coding-2").unwrap_err(),
        RegistryError::NotUsable(CapStatus::Revoked)
    );
}

#[test]
fn revoking_a_child_leaves_the_parent_usable() {
    let mut reg = Registry::new();
    let parent = root(&mut reg, 2);
    let child = reg
        .derive(
            &parent,
            "inst-thinking",
            "p-coding",
            Some("inst-coding"),
            path_cap("fs.write", "repo/src/**"),
        )
        .unwrap();
    reg.revoke(&child).unwrap();
    assert!(reg.resolve(&parent, "inst-thinking").is_ok());
    assert!(reg.resolve(&child, "inst-coding").is_err());
}

#[test]
fn revocation_bumps_the_epoch() {
    let mut reg = Registry::new();
    let parent = root(&mut reg, 1);
    let before = reg
        .resolve_ignoring_status(&parent, "inst-thinking")
        .unwrap()
        .revocation_epoch;
    let revocation = reg.revoke(&parent).unwrap();
    let after = reg
        .resolve_ignoring_status(&parent, "inst-thinking")
        .unwrap()
        .revocation_epoch;
    assert!(after > before, "epoch must advance");
    assert_eq!(revocation.epoch, after);
}

#[test]
fn revoked_capability_cannot_be_renewed() {
    let mut reg = Registry::new();
    let cap = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        Capability::new(
            "fs.read",
            vec!["read".to_string()],
            vec![
                Constraint::Path("repo/**".to_string()),
                Constraint::Expiry(1_000),
            ],
        ),
        1,
    );
    reg.revoke(&cap).unwrap();
    assert_eq!(
        reg.renew(&cap, "inst-thinking", 9_999).unwrap_err(),
        RegistryError::NotUsable(CapStatus::Revoked)
    );
}

#[test]
fn expiry_marks_due_capabilities_and_blocks_them() {
    let mut reg = Registry::new();
    let cap = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        Capability::new(
            "fs.read",
            vec!["read".to_string()],
            vec![
                Constraint::Path("repo/**".to_string()),
                Constraint::Expiry(100),
            ],
        ),
        1,
    );
    // Not yet due.
    assert!(reg.expire_due(50).is_empty());
    assert!(reg.resolve(&cap, "inst-thinking").is_ok());

    // Due now.
    let expired = reg.expire_due(100);
    assert_eq!(expired.len(), 1);
    assert_eq!(
        reg.resolve(&cap, "inst-thinking").unwrap_err(),
        RegistryError::NotUsable(CapStatus::Expired)
    );
}

#[test]
fn renewal_extends_the_deadline_without_un_revoking() {
    let mut reg = Registry::new();
    let cap = reg.mint_root(
        "p-human",
        "p-thinking",
        Some("inst-thinking"),
        Capability::new(
            "fs.read",
            vec!["read".to_string()],
            vec![
                Constraint::Path("repo/**".to_string()),
                Constraint::Expiry(100),
            ],
        ),
        1,
    );
    reg.renew(&cap, "inst-thinking", 500).unwrap();
    assert!(reg.expire_due(200).is_empty(), "renewed deadline must hold");
    assert!(reg.resolve(&cap, "inst-thinking").is_ok());
    assert_eq!(reg.expire_due(500).len(), 1);
}

#[test]
fn a_stale_lease_epoch_is_detectable() {
    // The broker records the epoch when it issues a lease; after revocation the
    // record's epoch no longer matches, which is the check that catches a
    // revocation racing an in-flight call.
    let mut reg = Registry::new();
    let cap = root(&mut reg, 1);
    let lease_epoch = reg
        .resolve_ignoring_status(&cap, "inst-thinking")
        .unwrap()
        .revocation_epoch;

    reg.revoke(&cap).unwrap();
    let current = reg
        .resolve_ignoring_status(&cap, "inst-thinking")
        .unwrap()
        .revocation_epoch;
    assert_ne!(lease_epoch, current, "a stale lease must be detectable");
}

#[test]
fn revoking_an_unknown_handle_is_refused() {
    let mut reg = Registry::new();
    let fake =
        safetyd::registry::CapHandle::from_string_for_test("h-ffffffffffffffffffffffffffffffff");
    assert_eq!(
        reg.revoke(&fake).unwrap_err(),
        RegistryError::UnknownHandle
    );
}
