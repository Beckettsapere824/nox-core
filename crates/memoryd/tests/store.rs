//! T60: content addressing deduplicates, a digest cannot lie about its content,
//! and the graph is traversable.

use std::path::PathBuf;

use memoryd::store::{
    digest_of, header_for, Edge, EdgeKind, ObjectKind, ObjectStore, StoreError,
};

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nox-t60-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn identical_content_deduplicates() {
    let root = temp_root("dedupe");
    let mut store = ObjectStore::open(&root).unwrap();

    let a = store
        .put(
            b"the same claim",
            header_for(ObjectKind::Claim, "ns-1", "p-thinking", 100),
        )
        .unwrap();
    let b = store
        .put(
            b"the same claim",
            header_for(ObjectKind::Claim, "ns-1", "p-coding", 200),
        )
        .unwrap();

    assert_eq!(a, b, "identical bytes must give one digest");
    assert_eq!(store.len(), 1, "one object, not two");

    // First writer's header wins: rewriting metadata would change history.
    assert_eq!(store.header(&a).unwrap().owner_principal_id, "p-thinking");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn different_content_gives_different_digests() {
    let root = temp_root("distinct");
    let mut store = ObjectStore::open(&root).unwrap();
    let a = store
        .put(b"claim a", header_for(ObjectKind::Claim, "ns", "p", 1))
        .unwrap();
    let b = store
        .put(b"claim b", header_for(ObjectKind::Claim, "ns", "p", 1))
        .unwrap();
    assert_ne!(a, b);
    assert_eq!(store.len(), 2);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_corrupted_object_is_caught_on_read() {
    // T60 bug confirmation: the first version returned the bytes and trusted the
    // filename, so on-disk corruption was served as data.
    let root = temp_root("corrupt");
    let mut store = ObjectStore::open(&root).unwrap();
    let digest = store
        .put(b"original bytes", header_for(ObjectKind::Evidence, "ns", "p", 1))
        .unwrap();

    // Overwrite the object file behind the store's back.
    let hex = digest.trim_start_matches("sha256:");
    let (prefix, rest) = hex.split_at(2);
    let path = root.join("objects").join(prefix).join(rest);
    std::fs::write(&path, b"tampered bytes").unwrap();

    let err = store.get(&digest).unwrap_err();
    match err {
        StoreError::DigestMismatch { expected, computed } => {
            assert_eq!(expected, digest);
            assert_ne!(computed, digest);
        }
        other => panic!("corruption must be caught, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_unknown_digest_is_reported_not_guessed() {
    let root = temp_root("unknown");
    let store = ObjectStore::open(&root).unwrap();
    let fake = digest_of(b"never stored");
    assert!(matches!(
        store.get(&fake).unwrap_err(),
        StoreError::UnknownObject(_)
    ));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_deleted_file_is_reported_as_missing_not_as_empty() {
    let root = temp_root("deleted");
    let mut store = ObjectStore::open(&root).unwrap();
    let digest = store
        .put(b"present", header_for(ObjectKind::Artifact, "ns", "p", 1))
        .unwrap();
    let hex = digest.trim_start_matches("sha256:");
    let (prefix, rest) = hex.split_at(2);
    std::fs::remove_file(root.join("objects").join(prefix).join(rest)).unwrap();

    let err = store.get(&digest).unwrap_err();
    assert!(matches!(err, StoreError::Io(_)), "got {err:?}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_graph_is_traversable() {
    let root = temp_root("graph");
    let mut store = ObjectStore::open(&root).unwrap();
    let claim = store
        .put(b"claim", header_for(ObjectKind::Claim, "ns", "p", 1))
        .unwrap();
    let evidence = store
        .put(b"evidence", header_for(ObjectKind::Evidence, "ns", "p", 1))
        .unwrap();
    let summary = store
        .put(b"summary", header_for(ObjectKind::Summary, "ns", "p", 1))
        .unwrap();

    store
        .add_edge(Edge {
            kind: EdgeKind::Supports,
            from: evidence.clone(),
            to: claim.clone(),
        })
        .unwrap();
    store
        .add_edge(Edge {
            kind: EdgeKind::DerivedFrom,
            from: summary.clone(),
            to: claim.clone(),
        })
        .unwrap();

    let supports = store.edges_from(&evidence, Some(EdgeKind::Supports));
    assert_eq!(supports.len(), 1);
    assert_eq!(supports[0].to, claim);

    // Walk from the evidence: it reaches the claim, not the summary (the summary
    // points at the claim, not the other way round).
    let reachable = store.walk(&evidence, 2);
    assert!(reachable.contains(&claim));
    assert!(!reachable.contains(&summary));

    // From the summary, one hop reaches the claim.
    let from_summary = store.walk(&summary, 1);
    assert!(from_summary.contains(&claim));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_edge_to_a_missing_object_is_refused() {
    let root = temp_root("edge");
    let mut store = ObjectStore::open(&root).unwrap();
    let claim = store
        .put(b"claim", header_for(ObjectKind::Claim, "ns", "p", 1))
        .unwrap();
    let missing = digest_of(b"not stored");

    let err = store
        .add_edge(Edge {
            kind: EdgeKind::Supports,
            from: missing.clone(),
            to: claim,
        })
        .unwrap_err();
    match err {
        StoreError::MissingEndpoint { missing: m, .. } => assert_eq!(m, missing),
        other => panic!("a dangling edge must be refused, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn objects_survive_reopening_the_store() {
    let root = temp_root("reopen");
    let digest = {
        let mut store = ObjectStore::open(&root).unwrap();
        let d = store
            .put(b"durable", header_for(ObjectKind::Spec, "ns", "p", 7))
            .unwrap();
        let other = store
            .put(b"other", header_for(ObjectKind::Spec, "ns", "p", 8))
            .unwrap();
        store
            .add_edge(Edge {
                kind: EdgeKind::Supersedes,
                from: other,
                to: d.clone(),
            })
            .unwrap();
        d
    };

    let reopened = ObjectStore::open(&root).unwrap();
    assert_eq!(reopened.len(), 2);
    assert_eq!(reopened.get(&digest).unwrap(), b"durable");
    assert_eq!(reopened.edges_from(&digest, None).len(), 0);
    let superseding: Vec<_> = reopened
        .edges_from(&digest, Some(EdgeKind::Supersedes))
        .into_iter()
        .collect();
    assert!(superseding.is_empty(), "the edge points at, not from, this digest");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn by_kind_filters_objects() {
    let root = temp_root("bykind");
    let mut store = ObjectStore::open(&root).unwrap();
    store
        .put(b"c1", header_for(ObjectKind::Claim, "ns", "p", 1))
        .unwrap();
    store
        .put(b"c2", header_for(ObjectKind::Claim, "ns", "p", 1))
        .unwrap();
    store
        .put(b"e1", header_for(ObjectKind::Evidence, "ns", "p", 1))
        .unwrap();

    assert_eq!(store.by_kind(ObjectKind::Claim).len(), 2);
    assert_eq!(store.by_kind(ObjectKind::Evidence).len(), 1);
    assert_eq!(store.by_kind(ObjectKind::Spec).len(), 0);

    let _ = std::fs::remove_dir_all(&root);
}
