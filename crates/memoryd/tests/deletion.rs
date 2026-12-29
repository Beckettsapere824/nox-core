//! T65: a deletion propagates to search, context and export, leaves a
//! verifiable proof, and a live index cannot serve deleted text.

use std::sync::atomic::{AtomicU64, Ordering};

use memoryd::context::{
    compile, Candidate, CompileRequest, ExclusionReason, Freshness, InstructionAuthority,
    Provenance, Trust,
};
use memoryd::deletion::{
    delete, export, verify_proof, DeletionException, DeletionScope, Tombstones,
};
use memoryd::index::TextIndex;
use memoryd::log::EventLog;
use memoryd::namespaces::NamespaceTable;
use memoryd::store::{digest_of, header_for, ObjectKind, ObjectStore};

static N: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "nox-t65-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

struct Fixture {
    root: std::path::PathBuf,
    store: ObjectStore,
    log: EventLog,
    index: TextIndex,
    tombstones: Tombstones,
    table: NamespaceTable,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fixture(tag: &str) -> Fixture {
    let root = scratch(tag);
    let _ = std::fs::remove_dir_all(&root);
    let mut store = ObjectStore::open(root.join("objects")).unwrap();
    let log = EventLog::open(root.join("log.db")).unwrap();
    let mut index = TextIndex::new();
    let mut table = NamespaceTable::new();
    table.create("ns-work", "p-thinking", Some("inst-thinking"), true);

    for (kind, text) in [
        (ObjectKind::Claim, "the secret launch date is march"),
        (ObjectKind::Claim, "public roadmap is published"),
    ] {
        let digest = store
            .put(
                text.as_bytes(),
                header_for(kind, "ns-work", "p-thinking", 1),
            )
            .unwrap();
        index.add(&digest, text);
    }

    Fixture {
        root,
        store,
        log,
        index,
        tombstones: Tombstones::new(),
        table,
    }
}

fn secret_digest() -> String {
    digest_of(b"the secret launch date is march")
}

#[test]
fn a_deleted_object_cannot_be_found_searched_or_compiled() {
    // T65 bug confirmation: the first version deleted the object file and left
    // the index, so a search still returned the digest and the context compiler
    // still had a candidate. The tombstone comes first, and the purge reaches
    // every surface.
    let mut f = fixture("propagate");
    let secret = secret_digest();
    assert_eq!(f.index.search("secret launch"), vec![secret.clone()]);

    let scope = DeletionScope {
        scope_id: "del-1".to_string(),
        namespace_id: None,
        digests: vec![secret.clone()],
        requested_by: "p-thinking".to_string(),
        reason: "user request".to_string(),
    };
    let proof = delete(
        &scope,
        &mut f.store,
        &mut f.index,
        &mut f.tombstones,
        &mut f.log,
        100,
        None,
    )
    .unwrap();

    assert!(proof.has_no_residual());
    assert!(f.index.search("secret launch").is_empty());
    assert!(f.store.get(&secret).is_err());
    assert!(f.tombstones.is_deleted(&secret));

    // The context compiler refuses it by tombstone even though the candidate
    // was already built.
    let request = CompileRequest {
        principal_id: "p-thinking".to_string(),
        instance_id: "inst-thinking".to_string(),
        namespace_id: "ns-work".to_string(),
        policy_version: "policy-1".to_string(),
        built_from_sequence: 0,
        budget_tokens: 1_000,
        cost_per_1k_micros: 0,
        corrections: Default::default(),
        deleted: f.tombstones.digests(),
    };
    let candidate = Candidate {
        digest: secret.clone(),
        kind: ObjectKind::Claim,
        namespace_id: "ns-work".to_string(),
        trust: Trust::UserStated,
        authority: InstructionAuthority::None,
        freshness: Freshness::Current,
        relevance: 100,
        tokens: 10,
        provenance: Provenance::direct("human"),
        claims_instruction: false,
    };
    let bundle = compile(
        &f.table,
        &request,
        &[candidate],
        &mut f.store,
        &mut f.log,
        101,
    )
    .unwrap();
    assert!(bundle.manifest.segments.is_empty());
    assert_eq!(
        bundle.manifest.excluded[0].reason,
        ExclusionReason::Deleted
    );
}

#[test]
fn a_namespace_deletion_removes_every_object_in_it() {
    let mut f = fixture("namespace");
    let scope = DeletionScope {
        scope_id: "del-ns".to_string(),
        namespace_id: Some("ns-work".to_string()),
        digests: Vec::new(),
        requested_by: "p-thinking".to_string(),
        reason: "delete workspace".to_string(),
    };
    let proof = delete(
        &scope,
        &mut f.store,
        &mut f.index,
        &mut f.tombstones,
        &mut f.log,
        100,
        None,
    )
    .unwrap();
    assert_eq!(proof.digests.len(), 2);
    assert!(f.index.is_empty());
    assert!(
        f.store.headers_in_namespace("ns-work").is_empty(),
        "every object in the deleted namespace is gone"
    );
    assert!(f.index.search("roadmap").is_empty());
}

#[test]
fn an_export_withholds_a_tombstoned_object() {
    let mut f = fixture("export");
    let secret = secret_digest();
    let scope = DeletionScope {
        scope_id: "del-1".to_string(),
        namespace_id: None,
        digests: vec![secret.clone()],
        requested_by: "p-thinking".to_string(),
        reason: "user request".to_string(),
    };
    delete(
        &scope,
        &mut f.store,
        &mut f.index,
        &mut f.tombstones,
        &mut f.log,
        100,
        None,
    )
    .unwrap();

    let export_scope = DeletionScope {
        scope_id: "export-all".to_string(),
        namespace_id: Some("ns-work".to_string()),
        digests: Vec::new(),
        requested_by: "p-thinking".to_string(),
        reason: "export".to_string(),
    };
    // Even if the object bytes were somehow still on disk, the tombstone list
    // is what the export consults.
    let package = export(
        "exp-1",
        "p-thinking",
        &export_scope,
        &f.store,
        &f.tombstones,
        110,
    )
    .unwrap();
    assert!(package.withheld.contains(&secret));
    assert!(!package.objects.contains(&secret));
}

#[test]
fn the_proof_verifies_and_a_doctored_proof_does_not() {
    let mut f = fixture("proof");
    let secret = secret_digest();
    let scope = DeletionScope {
        scope_id: "del-1".to_string(),
        namespace_id: None,
        digests: vec![secret.clone()],
        requested_by: "p-thinking".to_string(),
        reason: "user request".to_string(),
    };
    let proof = delete(
        &scope,
        &mut f.store,
        &mut f.index,
        &mut f.tombstones,
        &mut f.log,
        100,
        Some(5_000),
    )
    .unwrap();

    assert_eq!(
        proof.exceptions,
        vec![DeletionException {
            surface: "backup".to_string(),
            reason: "backup copy expires at the recorded deadline".to_string(),
            expires_at: Some(5_000),
        }]
    );
    assert!(proof.has_no_residual());
    assert!(!proof.is_clean(), "a declared exception is not a clean proof");

    let digest = proof.digest();
    verify_proof(&proof, &f.store, &f.index, &digest).unwrap();

    let mut doctored = proof.clone();
    doctored.exceptions.clear();
    let err = verify_proof(&doctored, &f.store, &f.index, &digest).unwrap_err();
    assert!(matches!(err, memoryd::deletion::DeletionError::Store(_)));
}

#[test]
fn an_empty_scope_is_refused() {
    let mut f = fixture("empty");
    let scope = DeletionScope {
        scope_id: "del-none".to_string(),
        namespace_id: Some("ns-missing".to_string()),
        digests: Vec::new(),
        requested_by: "p-thinking".to_string(),
        reason: "typo".to_string(),
    };
    let err = delete(
        &scope,
        &mut f.store,
        &mut f.index,
        &mut f.tombstones,
        &mut f.log,
        100,
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        memoryd::deletion::DeletionError::EmptyScope(_)
    ));
    assert!(!f.store.is_empty(), "a failed deletion must not purge");
}

#[test]
fn the_deletion_is_recorded_in_the_log_before_and_after() {
    let mut f = fixture("log");
    let secret = secret_digest();
    let scope = DeletionScope {
        scope_id: "del-1".to_string(),
        namespace_id: None,
        digests: vec![secret],
        requested_by: "p-thinking".to_string(),
        reason: "user request".to_string(),
    };
    delete(
        &scope,
        &mut f.store,
        &mut f.index,
        &mut f.tombstones,
        &mut f.log,
        100,
        None,
    )
    .unwrap();

    let events: Vec<String> = (1..=f.log.len().unwrap())
        .filter_map(|s| f.log.get(s).unwrap())
        .map(|e| e.event_type)
        .collect();
    assert_eq!(
        events,
        vec!["deletion.requested".to_string(), "deletion.completed".to_string()],
        "tombstone before purge, completion after"
    );
}
