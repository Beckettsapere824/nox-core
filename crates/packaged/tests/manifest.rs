//! T74: a valid package passes, a missing capability declaration or an
//! undeclared blob is refused, and ambient authority is refused.

use std::collections::BTreeMap;

use packaged::manifest::{
    parse_capabilities, parse_manifest, validate_capabilities, validate_manifest, validate_pair,
    ApiRange, CapabilityManifest, CapabilityRequest, ConstraintValue, DataClasses, Delegation,
    Entrypoint, Maintainer, ManifestError, PackageKind, PackageManifest, CAPABILITY_SCHEMA,
    PACKAGE_SCHEMA,
};

const DIGEST_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn manifest(kind: PackageKind) -> PackageManifest {
    PackageManifest {
        schema: PACKAGE_SCHEMA.to_string(),
        id: "dev.example.coder".to_string(),
        name: "Coder".to_string(),
        version: "1.2.3".to_string(),
        kind,
        entrypoints: vec![Entrypoint {
            name: "main".to_string(),
            carrier: "at-ir".to_string(),
            digest: DIGEST_A.to_string(),
        }],
        api: ApiRange { min: 1, max: 1 },
        capability_manifest: DIGEST_B.to_string(),
        model_requirements: DIGEST_A.to_string(),
        dependencies: DIGEST_A.to_string(),
        data: DataClasses {
            read: vec!["workspace.code".to_string()],
            write: vec!["workspace.code".to_string()],
            egress: vec![],
            retention_days_max: 30,
        },
        maintainer: Maintainer {
            identity: "oidc:https://token.actions.example/repo".to_string(),
        },
        license: "Apache-2.0".to_string(),
    }
}

fn capability(id: &str, resource: &str) -> CapabilityRequest {
    CapabilityRequest {
        id: id.to_string(),
        resource: resource.to_string(),
        actions: vec!["read".to_string()],
        constraints: BTreeMap::new(),
        reason_code: "test".to_string(),
    }
}

fn capabilities(required: Vec<CapabilityRequest>) -> CapabilityManifest {
    CapabilityManifest {
        schema: CAPABILITY_SCHEMA.to_string(),
        required,
        optional: Vec::new(),
        forbidden: vec![],
        delegation: Delegation {
            max_depth: 1,
            max_children: 4,
            attenuation_only: true,
        },
    }
}

#[test]
fn a_valid_package_passes() {
    let package = manifest(PackageKind::Agent);
    validate_manifest(&package).unwrap();
    let caps = capabilities(vec![capability("fs.workspace.read", "workspace.current")]);
    validate_capabilities(&caps, PackageKind::Agent).unwrap();
    validate_pair(&package, &caps, DIGEST_B, &[DIGEST_A]).unwrap();
}

#[test]
fn a_bare_email_is_not_a_maintainer_identity() {
    let mut package = manifest(PackageKind::Agent);
    package.maintainer.identity = "someone@example.com".to_string();
    assert!(matches!(
        validate_manifest(&package).unwrap_err(),
        ManifestError::UnverifiableMaintainer(_)
    ));
}

#[test]
fn a_non_reverse_domain_id_is_refused() {
    let mut package = manifest(PackageKind::Agent);
    package.id = "coder".to_string();
    assert!(matches!(
        validate_manifest(&package).unwrap_err(),
        ManifestError::BadId(_)
    ));
}

#[test]
fn a_bad_version_is_refused() {
    let mut package = manifest(PackageKind::Agent);
    package.version = "latest".to_string();
    assert!(matches!(
        validate_manifest(&package).unwrap_err(),
        ManifestError::BadVersion(_)
    ));
}

#[test]
fn an_ambient_capability_is_refused() {
    // T74 bug confirmation: the first validator accepted `fs.all` because it
    // only checked that the string parsed.
    let caps = capabilities(vec![capability("fs.all", "/")]);
    assert_eq!(
        validate_capabilities(&caps, PackageKind::Agent).unwrap_err(),
        ManifestError::AmbientAuthority {
            capability: "fs.all".to_string()
        }
    );
}

#[test]
fn an_undeclared_entrypoint_blob_is_refused() {
    let package = manifest(PackageKind::Agent);
    let caps = capabilities(vec![capability("fs.workspace.read", "workspace.current")]);
    // The declared blobs all present: this is the valid case.
    validate_pair(&package, &caps, DIGEST_B, &[DIGEST_A, DIGEST_B]).unwrap();

    // An entrypoint whose blob is absent is an incomplete package: undeclared
    // means absent.
    let err = validate_pair(&package, &caps, DIGEST_B, &[]).unwrap_err();
    assert_eq!(
        err,
        ManifestError::BadDigest {
            entrypoint: "main".to_string(),
            digest: DIGEST_A.to_string()
        }
    );
}

#[test]
fn a_capability_digest_mismatch_is_refused() {
    let package = manifest(PackageKind::Agent);
    let caps = capabilities(vec![capability("fs.workspace.read", "workspace.current")]);
    let err = validate_pair(&package, &caps, DIGEST_A, &[DIGEST_A]).unwrap_err();
    assert!(matches!(err, ManifestError::BadDigest { .. }));
}

#[test]
fn a_restricted_kind_cannot_request_a_write() {
    let caps = capabilities(vec![capability("fs.write.workspace", "workspace.current")]);
    let err = validate_capabilities(&caps, PackageKind::PolicyPack).unwrap_err();
    assert!(matches!(
        err,
        ManifestError::RestrictedKindViolation { .. }
    ));
}

#[test]
fn an_undecidable_constraint_is_refused() {
    let mut request = capability("net.https", "docs.example");
    request
        .constraints
        .insert("vibes".to_string(), ConstraintValue::Text("good".to_string()));
    let caps = capabilities(vec![request]);
    assert_eq!(
        validate_capabilities(&caps, PackageKind::Agent).unwrap_err(),
        ManifestError::UndecidableConstraint {
            capability: "net.https".to_string(),
            key: "vibes".to_string()
        }
    );
}

#[test]
fn a_capability_in_both_required_and_forbidden_is_refused() {
    let mut caps = capabilities(vec![capability("net.https", "docs.example")]);
    caps.forbidden.push("net.https".to_string());
    assert!(matches!(
        validate_capabilities(&caps, PackageKind::Agent).unwrap_err(),
        ManifestError::SelfContradiction { .. }
    ));
}

#[test]
fn delegation_that_amplifies_is_refused() {
    let mut caps = capabilities(vec![capability("fs.workspace.read", "workspace.current")]);
    caps.delegation.attenuation_only = false;
    assert_eq!(
        validate_capabilities(&caps, PackageKind::Agent).unwrap_err(),
        ManifestError::DelegationAmplifies
    );
}

#[test]
fn a_manifest_larger_than_the_bound_is_refused() {
    let big = vec![b' '; packaged::manifest::MAX_MANIFEST_BYTES + 1];
    assert!(matches!(
        parse_manifest(&big).unwrap_err(),
        ManifestError::TooLarge { .. }
    ));
}

#[test]
fn a_manifest_round_trips_through_json() {
    let package = manifest(PackageKind::Agent);
    let bytes = serde_json::to_vec(&package).unwrap();
    let parsed = parse_manifest(&bytes).unwrap();
    assert_eq!(parsed, package);

    let caps = capabilities(vec![capability("fs.workspace.read", "workspace.current")]);
    let bytes = serde_json::to_vec(&caps).unwrap();
    assert_eq!(parse_capabilities(&bytes).unwrap(), caps);
}

#[test]
fn malformed_json_is_reported() {
    assert!(matches!(
        parse_manifest(b"{not json").unwrap_err(),
        ManifestError::Malformed(_)
    ));
}
