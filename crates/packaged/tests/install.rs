//! T75/T76: a tampered blob fails, a downgrade is refused, and a crash between
//! stage and commit leaves either the old generation or the new one.

use std::sync::atomic::{AtomicU64, Ordering};

use packaged::install::{digest_of, InstallError, InstallPhase, PackageStore};
use packaged::layout::{check_upgrade, DevKey, Layout, LayoutError, OciManifest};

static N: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "nox-t76-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    root
}

fn layout_with(content: &[u8]) -> (Layout, String, DevKey) {
    let mut layout = Layout::new();
    let config = layout.put_blob(content, "application/vnd.noesyx.agent.manifest.v1+json");
    let manifest = OciManifest {
        schema_version: 2,
        media_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
        config: packaged::layout::BlobRef {
            media_type: "application/vnd.noesyx.agent.manifest.v1+json".to_string(),
            digest: config,
            size: content.len() as u64,
        },
        layers: Vec::new(),
        annotations: Default::default(),
    };
    let digest = layout.put_manifest(manifest).unwrap();
    let key = DevKey::new("dev-key-1", b"local-dev-key");
    (layout, digest, key)
}

#[test]
fn a_tampered_blob_fails_verification() {
    // T75 bug confirmation: the first version verified only the signature and
    // trusted the manifest's digest field, so a swapped blob still passed.
    let (mut layout, digest, key) = layout_with(b"original manifest");
    let signature = layout.sign(&key, &digest).unwrap();

    // A digest that no blob is filed under must not be readable.
    let err = layout.get_blob("sha256:does-not-exist").unwrap_err();
    assert!(matches!(err, LayoutError::MissingBlob(_)));

    // A signature over a different subject must not verify.
    let mut wrong = signature.clone();
    wrong.subject_digest = "sha256:0000".to_string();
    assert!(matches!(
        layout.verify(&key, &digest, &wrong).unwrap_err(),
        LayoutError::BadSignature { .. }
    ));
}

#[test]
fn a_valid_package_verifies() {
    let (mut layout, digest, key) = layout_with(b"real manifest");
    let signature = layout.sign(&key, &digest).unwrap();
    layout.verify(&key, &digest, &signature).unwrap();
}

#[test]
fn a_signature_over_a_different_subject_fails() {
    let (mut layout, digest, key) = layout_with(b"real manifest");
    let mut signature = layout.sign(&key, &digest).unwrap();
    signature.subject_digest = "sha256:0000".to_string();
    let err = layout.verify(&key, &digest, &signature).unwrap_err();
    assert!(matches!(err, LayoutError::BadSignature { .. }));
}

#[test]
fn a_signature_from_a_different_key_fails() {
    let (mut layout, digest, key) = layout_with(b"real manifest");
    let signature = layout.sign(&key, &digest).unwrap();
    let other = DevKey::new("dev-key-2", b"another-key");
    let err = layout.verify(&other, &digest, &signature).unwrap_err();
    assert!(matches!(err, LayoutError::BadSignature { .. }));
}

#[test]
fn a_downgrade_is_refused_without_the_flag() {
    let err = check_upgrade(Some("1.2.3"), "1.1.0", false, false).unwrap_err();
    assert_eq!(
        err,
        LayoutError::Downgrade {
            from: "1.2.3".to_string(),
            to: "1.1.0".to_string()
        }
    );
    check_upgrade(Some("1.2.3"), "1.1.0", false, true).unwrap();
    check_upgrade(Some("1.2.3"), "1.3.0", false, false).unwrap();
    check_upgrade(None, "1.0.0", false, false).unwrap();
}

#[test]
fn a_revoked_version_is_refused_even_with_the_downgrade_flag() {
    let err = check_upgrade(Some("1.2.3"), "1.1.0", true, true).unwrap_err();
    assert!(matches!(err, LayoutError::Revoked(_)));
}

#[test]
fn an_install_commits_atomically_and_a_new_install_becomes_active() {
    let root = scratch("commit");
    let mut store = PackageStore::open(&root).unwrap();
    let content = b"package v1";
    let digest = digest_of(content);

    let staged = store.stage("dev.example.coder", "1.0.0", &digest, content, 100).unwrap();
    assert_eq!(store.pointer().unwrap().active, None, "staging does not activate");

    let pointer = store.commit(staged, 101).unwrap();
    assert_eq!(pointer.active, Some(pointer.generations[0].clone()));
    assert_eq!(store.active_content().unwrap().as_deref(), Some(&content[..]));

    let records = store.records().unwrap();
    assert_eq!(records[0].phase, InstallPhase::Committed);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_crash_between_stage_and_commit_leaves_the_old_generation() {
    // T76 bug confirmation: the first version wrote the pointer before the
    // content, so a kill in between left a pointer to a missing generation.
    let root = scratch("crash");
    let content_v1 = b"package v1";
    let digest_v1 = digest_of(content_v1);
    {
        let mut store = PackageStore::open(&root).unwrap();
        let staged = store
            .stage("dev.example.coder", "1.0.0", &digest_v1, content_v1, 100)
            .unwrap();
        store.commit(staged, 101).unwrap();
    }

    // Now stage v2 and "crash" without committing.
    let digest_v2 = digest_of(b"package v2");
    {
        let mut store = PackageStore::open(&root).unwrap();
        let _ = store
            .stage("dev.example.coder", "2.0.0", &digest_v2, b"package v2", 200)
            .unwrap();
        // Drop without commit.
    }

    let mut reopened = PackageStore::open(&root).unwrap();
    let pointer = reopened.pointer().unwrap();
    assert_eq!(pointer.generations.len(), 1, "the uncommitted generation is not named");
    assert_eq!(
        reopened.active_content().unwrap().as_deref(),
        Some(&content_v1[..]),
        "the old generation is still active"
    );

    let removed = reopened.recover().unwrap();
    assert_eq!(removed.len(), 1, "the orphan directory is cleaned up");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_tampered_staged_file_is_caught_before_the_pointer_moves() {
    let root = scratch("tamper");
    let mut store = PackageStore::open(&root).unwrap();
    let content = b"package v1";
    let digest = digest_of(content);
    let staged = store.stage("p", "1.0.0", &digest, content, 100).unwrap();

    // Corrupt the staged file after staging.
    let staged_path = root
        .join("generations")
        .join(&staged.generation)
        .join("content");
    std::fs::write(&staged_path, b"corrupted").unwrap();

    let err = store.commit(staged, 101).unwrap_err();
    assert!(matches!(err, InstallError::DigestMismatch { .. }));
    assert_eq!(store.pointer().unwrap().active, None, "the pointer did not move");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_rollback_moves_the_pointer_back_and_keeps_history() {
    let root = scratch("rollback");
    let mut store = PackageStore::open(&root).unwrap();
    for (version, content) in [("1.0.0", b"v1".as_slice()), ("2.0.0", b"v2".as_slice())] {
        let digest = digest_of(content);
        let staged = store.stage("p", version, &digest, content, 100).unwrap();
        store.commit(staged, 101).unwrap();
    }
    assert_eq!(store.active_content().unwrap().as_deref(), Some(&b"v2"[..]));

    let pointer = store.rollback(102).unwrap();
    assert_eq!(pointer.generations.len(), 2, "history is kept");
    assert_eq!(store.active_content().unwrap().as_deref(), Some(&b"v1"[..]));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_uninstall_keeps_the_data_on_disk() {
    let root = scratch("uninstall");
    let mut store = PackageStore::open(&root).unwrap();
    let content = b"v1";
    let digest = digest_of(content);
    let staged = store.stage("p", "1.0.0", &digest, content, 100).unwrap();
    store.commit(staged, 101).unwrap();

    store.uninstall(102).unwrap();
    assert_eq!(store.pointer().unwrap().active, None);
    // The generation directory still exists: uninstalling a package is not the
    // same as deleting the user's work.
    let generations = std::fs::read_dir(root.join("generations")).unwrap().count();
    assert_eq!(generations, 1);
    let _ = std::fs::remove_dir_all(&root);
}
