//! T61: a worker cannot read another agent's namespace, and revoking the share
//! makes the next read fail.

use memoryd::namespaces::{
    task_slice, NamespaceTable, VisibilityError,
};
use memoryd::store::{header_for, ObjectKind, ObjectStore};

fn headers() -> Vec<memoryd::store::ObjectHeader> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "nox-t61-h-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let mut store = ObjectStore::open(&root).unwrap();
    let mut out = Vec::new();
    for (i, kind) in [
        ObjectKind::Claim,
        ObjectKind::Evidence,
        ObjectKind::Spec,
    ]
    .iter()
    .enumerate()
    {
        let digest = store
            .put(
                format!("body-{i}").as_bytes(),
                header_for(*kind, "ns-thinking", "p-thinking", 1),
            )
            .unwrap();
        out.push(store.header(&digest).unwrap().clone());
    }
    let _ = std::fs::remove_dir_all(&root);
    out
}

#[test]
fn an_owner_reads_its_own_namespace() {
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), false);
    assert!(table.can_read("ns-thinking", "inst-thinking", "claim").is_ok());
}

#[test]
fn a_worker_cannot_read_another_namespaces_objects() {
    // T61 bug confirmation: the first version filtered by namespace only when
    // the caller remembered to pass it, so a coding instance saw everything.
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), false);
    let err = table
        .can_read("ns-thinking", "inst-coding", "claim")
        .unwrap_err();
    match err {
        VisibilityError::NotVisible { namespace, reader } => {
            assert_eq!(namespace, "ns-thinking");
            assert_eq!(reader, "inst-coding");
        }
        other => panic!("a foreign read must be refused, got {other:?}"),
    }
}

#[test]
fn a_share_lets_the_grantee_read() {
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);
    table
        .share("grant-1", "ns-thinking", "inst-coding", vec![])
        .unwrap();
    assert!(table.can_read("ns-thinking", "inst-coding", "claim").is_ok());
    assert!(table
        .can_read("ns-thinking", "inst-coding", "evidence")
        .is_ok());
}

#[test]
fn revoking_the_share_makes_the_next_read_fail() {
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);
    table
        .share("grant-1", "ns-thinking", "inst-coding", vec![])
        .unwrap();
    assert!(table.can_read("ns-thinking", "inst-coding", "claim").is_ok());

    assert!(table.revoke("grant-1"));
    let err = table
        .can_read("ns-thinking", "inst-coding", "claim")
        .unwrap_err();
    assert!(matches!(err, VisibilityError::Revoked { .. }), "got {err:?}");
}

#[test]
fn a_grant_limited_to_kinds_does_not_leak_other_kinds() {
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);
    table
        .share(
            "grant-1",
            "ns-thinking",
            "inst-coding",
            vec!["claim".to_string()],
        )
        .unwrap();
    assert!(table.can_read("ns-thinking", "inst-coding", "claim").is_ok());
    let err = table
        .can_read("ns-thinking", "inst-coding", "evidence")
        .unwrap_err();
    match err {
        VisibilityError::KindNotGranted { kind, .. } => assert_eq!(kind, "evidence"),
        other => panic!("a kind-limited grant must refuse others, got {other:?}"),
    }
}

#[test]
fn a_private_namespace_cannot_be_shared_at_all() {
    let mut table = NamespaceTable::new();
    table.create("ns-private", "p-thinking", Some("inst-thinking"), false);
    let err = table
        .share("grant-1", "ns-private", "inst-coding", vec![])
        .unwrap_err();
    assert!(matches!(err, VisibilityError::NotShareable(_)), "got {err:?}");
}

#[test]
fn the_task_slice_contains_only_what_the_worker_may_see() {
    let hs = headers();
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);
    table
        .share(
            "grant-1",
            "ns-thinking",
            "inst-coding",
            vec!["claim".to_string()],
        )
        .unwrap();

    let slice = task_slice(&table, "ns-thinking", "inst-coding", &hs).expect("slice");
    assert_eq!(slice.kinds, vec!["claim".to_string()]);
    assert_eq!(slice.digests.len(), 1, "only the claim is visible");
}

#[test]
fn a_worker_with_no_visibility_gets_a_refusal_not_an_empty_slice() {
    // An empty slice would read as "this task has no material", which is a false
    // statement. The refusal is the honest answer.
    let hs = headers();
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), false);
    let err = task_slice(&table, "ns-thinking", "inst-coding", &hs).unwrap_err();
    assert!(matches!(err, VisibilityError::NotVisible { .. }), "got {err:?}");
}

#[test]
fn visible_objects_filters_by_namespace_and_grant() {
    let hs = headers();
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);
    table.create("ns-other", "p-other", Some("inst-other"), false);

    // Before sharing, the coding instance sees nothing from ns-thinking.
    assert!(table.visible_objects("inst-coding", &hs).is_empty());

    table
        .share("grant-1", "ns-thinking", "inst-coding", vec![])
        .unwrap();
    assert_eq!(table.visible_objects("inst-coding", &hs).len(), 3);

    // The owner of another namespace is unaffected.
    assert!(table.visible_objects("inst-other", &hs).is_empty());
}

#[test]
fn an_unknown_namespace_is_reported() {
    let table = NamespaceTable::new();
    assert!(matches!(
        table.can_read("nope", "inst", "claim").unwrap_err(),
        VisibilityError::UnknownNamespace(_)
    ));
}
