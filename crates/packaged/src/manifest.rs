//! The `.nox` package format and manifest schema (T74).
//!
//! A package is a capability contract, not a tarball with a name. The manifest
//! declares entrypoints, an API range, a capability manifest, model
//! requirements, dependencies and data classes. Installation checks the
//! declaration; the rule is **undeclared means absent**:
//!
//! - an entrypoint blob whose digest is not in the manifest is refused;
//! - a capability the capability manifest does not declare cannot be used,
//!   even if the runtime would otherwise grant it;
//! - an ambient-authority capability (`fs.all`, `net.all`, `tool.all`,
//!   `credential.all`) is refused for a third-party package outright;
//! - a constraint that cannot be decided mechanically is not a security
//!   promise, so it is refused rather than accepted as prose.
//!
//! Validation is a pure function over the parsed manifest. The parser is
//! deliberately strict: it bounds the size and the depth of the JSON, so a
//! hostile package cannot exhaust the installer.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The package manifest schema string.
pub const PACKAGE_SCHEMA: &str = "noesyx.agent.package/v1";
pub const CAPABILITY_SCHEMA: &str = "noesyx.agent.capability/v1";

/// The largest manifest the parser will accept, in bytes.
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageKind {
    Agent,
    Tool,
    Skill,
    ModelAdapter,
    PolicyPack,
    EvalPack,
    UiPack,
}

impl PackageKind {
    /// Kinds that may never request a file write, a credential or a device.
    pub fn is_restricted(self) -> bool {
        matches!(
            self,
            Self::PolicyPack | Self::EvalPack | Self::ModelAdapter
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Tool => "tool",
            Self::Skill => "skill",
            Self::ModelAdapter => "model-adapter",
            Self::PolicyPack => "policy-pack",
            Self::EvalPack => "eval-pack",
            Self::UiPack => "ui-pack",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Entrypoint {
    pub name: String,
    /// `at-ir`, `wasm-component`, `native`, `ui`.
    pub carrier: String,
    pub digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApiRange {
    pub min: u16,
    pub max: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DataClasses {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub egress: Vec<String>,
    pub retention_days_max: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Maintainer {
    /// A verifiable identity, e.g. `oidc:...`. A bare email is not identity.
    pub identity: String,
}

/// The authoritative package manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageManifest {
    pub schema: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub entrypoints: Vec<Entrypoint>,
    pub api: ApiRange,
    pub capability_manifest: String,
    pub model_requirements: String,
    pub dependencies: String,
    pub data: DataClasses,
    pub maintainer: Maintainer,
    pub license: String,
}

/// One capability the package requests.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapabilityRequest {
    pub id: String,
    pub resource: String,
    pub actions: Vec<String>,
    /// Constraints must be mechanically decidable. A free-text constraint is
    /// refused because it cannot be enforced.
    pub constraints: BTreeMap<String, ConstraintValue>,
    pub reason_code: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConstraintValue {
    Text(String),
    Number(u64),
    List(Vec<String>),
}

impl ConstraintValue {
    /// The constraint dimensions this system can decide.
    pub fn is_decidable(key: &str) -> bool {
        matches!(
            key,
            "path_prefixes"
                | "hosts"
                | "methods"
                | "max_bytes_per_task"
                | "max_response_bytes"
                | "timeout_sec_max"
                | "money_usd_max_per_task"
                | "max_depth"
                | "max_children"
                | "data_classes"
                | "network"
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapabilityManifest {
    pub schema: String,
    pub required: Vec<CapabilityRequest>,
    pub optional: Vec<CapabilityRequest>,
    pub forbidden: Vec<String>,
    pub delegation: Delegation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Delegation {
    pub max_depth: u32,
    pub max_children: u32,
    pub attenuation_only: bool,
}

/// Ambient-authority names that no third-party package may request.
pub const AMBIENT_CAPABILITIES: [&str; 8] = [
    "fs.all",
    "net.all",
    "tool.all",
    "credential.all",
    "device.all",
    "system.all",
    "process.all",
    "memory.all",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestError {
    /// The JSON did not parse, or was larger than the bound.
    Malformed(String),
    TooLarge { bytes: usize, max: usize },
    WrongSchema { found: String, expected: String },
    /// The id is not reverse-domain form, so it is not a stable identity.
    BadId(String),
    /// The version is not SemVer.
    BadVersion(String),
    EmptyEntrypoints,
    /// A digest is not `sha256:<64 hex>`.
    BadDigest { entrypoint: String, digest: String },
    /// The API range is empty or inverted.
    BadApiRange { min: u16, max: u16 },
    /// A bare email is not an identity.
    UnverifiableMaintainer(String),
    /// The package requests ambient authority.
    AmbientAuthority { capability: String },
    /// A restricted kind requested something it may never have.
    RestrictedKindViolation { kind: String, capability: String },
    /// A constraint dimension this system cannot decide.
    UndecidableConstraint { capability: String, key: String },
    /// The capability id appears in both required and forbidden.
    SelfContradiction { capability: String },
    /// Delegation would allow amplification.
    DelegationAmplifies,
}

/// Parse a manifest with a size bound. Depth is bounded by the serde default
/// recursion limit, which is 128.
pub fn parse_manifest(bytes: &[u8]) -> Result<PackageManifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge {
            bytes: bytes.len(),
            max: MAX_MANIFEST_BYTES,
        });
    }
    serde_json::from_slice(bytes).map_err(|e| ManifestError::Malformed(e.to_string()))
}

/// Parse a capability manifest with the same bound.
pub fn parse_capabilities(bytes: &[u8]) -> Result<CapabilityManifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge {
            bytes: bytes.len(),
            max: MAX_MANIFEST_BYTES,
        });
    }
    serde_json::from_slice(bytes).map_err(|e| ManifestError::Malformed(e.to_string()))
}

fn is_sha256(digest: &str) -> bool {
    match digest.strip_prefix("sha256:") {
        Some(hex) => hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()),
        None => false,
    }
}

fn is_reverse_domain(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn is_semver(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Validate a package manifest on its own.
pub fn validate_manifest(manifest: &PackageManifest) -> Result<(), ManifestError> {
    if manifest.schema != PACKAGE_SCHEMA {
        return Err(ManifestError::WrongSchema {
            found: manifest.schema.clone(),
            expected: PACKAGE_SCHEMA.to_string(),
        });
    }
    if !is_reverse_domain(&manifest.id) {
        return Err(ManifestError::BadId(manifest.id.clone()));
    }
    if !is_semver(&manifest.version) {
        return Err(ManifestError::BadVersion(manifest.version.clone()));
    }
    if manifest.entrypoints.is_empty() {
        return Err(ManifestError::EmptyEntrypoints);
    }
    for entrypoint in &manifest.entrypoints {
        if !is_sha256(&entrypoint.digest) {
            return Err(ManifestError::BadDigest {
                entrypoint: entrypoint.name.clone(),
                digest: entrypoint.digest.clone(),
            });
        }
    }
    if manifest.api.min == 0 || manifest.api.min > manifest.api.max {
        return Err(ManifestError::BadApiRange {
            min: manifest.api.min,
            max: manifest.api.max,
        });
    }
    if !manifest.maintainer.identity.contains(':') {
        return Err(ManifestError::UnverifiableMaintainer(
            manifest.maintainer.identity.clone(),
        ));
    }
    Ok(())
}

/// Validate a capability manifest against the package kind.
pub fn validate_capabilities(
    manifest: &CapabilityManifest,
    kind: PackageKind,
) -> Result<(), ManifestError> {
    if manifest.schema != CAPABILITY_SCHEMA {
        return Err(ManifestError::WrongSchema {
            found: manifest.schema.clone(),
            expected: CAPABILITY_SCHEMA.to_string(),
        });
    }
    if !manifest.delegation.attenuation_only {
        return Err(ManifestError::DelegationAmplifies);
    }

    let mut seen: Vec<&str> = Vec::new();
    for request in manifest.required.iter().chain(manifest.optional.iter()) {
        // Ambient authority is refused for every third-party package.
        if AMBIENT_CAPABILITIES.contains(&request.id.as_str()) {
            return Err(ManifestError::AmbientAuthority {
                capability: request.id.clone(),
            });
        }
        // A restricted kind may never ask for write, credential or device.
        if kind.is_restricted()
            && (request.id.starts_with("fs.write")
                || request.id.starts_with("credential")
                || request.id.starts_with("device"))
        {
            return Err(ManifestError::RestrictedKindViolation {
                kind: kind.as_str().to_string(),
                capability: request.id.clone(),
            });
        }
        // Every constraint must be one this system can decide.
        for key in request.constraints.keys() {
            if !ConstraintValue::is_decidable(key) {
                return Err(ManifestError::UndecidableConstraint {
                    capability: request.id.clone(),
                    key: key.clone(),
                });
            }
        }
        if manifest.forbidden.iter().any(|f| f == &request.id) {
            return Err(ManifestError::SelfContradiction {
                capability: request.id.clone(),
            });
        }
        if seen.contains(&request.id.as_str()) {
            return Err(ManifestError::SelfContradiction {
                capability: request.id.clone(),
            });
        }
        seen.push(&request.id);
    }
    Ok(())
}

/// Validate both manifests together: the package's capability digest must match
/// the capability manifest actually supplied, and every entrypoint digest must
/// be one the installer was given.
pub fn validate_pair(
    manifest: &PackageManifest,
    capabilities: &CapabilityManifest,
    capability_digest: &str,
    blobs: &[&str],
) -> Result<(), ManifestError> {
    validate_manifest(manifest)?;
    validate_capabilities(capabilities, manifest.kind)?;
    if manifest.capability_manifest != capability_digest {
        return Err(ManifestError::BadDigest {
            entrypoint: "capability_manifest".to_string(),
            digest: manifest.capability_manifest.clone(),
        });
    }
    // Undeclared means absent: a blob not named by an entrypoint is not part of
    // the package, and an entrypoint with no blob is incomplete.
    for entrypoint in &manifest.entrypoints {
        if !blobs.iter().any(|b| *b == entrypoint.digest) {
            return Err(ManifestError::BadDigest {
                entrypoint: entrypoint.name.clone(),
                digest: entrypoint.digest.clone(),
            });
        }
    }
    Ok(())
}
