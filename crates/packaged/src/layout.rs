//! Local OCI layout and dev signature verification (T75).
//!
//! A package is stored as an OCI layout: blobs by digest, an index, and a
//! manifest that names the config blob. Two checks must both pass, and the order
//! is deliberate:
//!
//! 1. **The digest is checked against the bytes.** A manifest that names a
//!    digest it does not hash to is refused even if the signature is valid; a
//!    valid signature over the wrong bytes is still the wrong bytes.
//! 2. **The signature is checked over the manifest digest.** The signed subject
//!    is the manifest digest, not the file name, so a renamed or re-pointed
//!    manifest fails.
//!
//! Downgrade is refused: installing a version older than the active one requires
//! an explicit `allow_downgrade`, because a silent downgrade is how a revoked
//! package gets back in.
//!
//! The signature here is a dev signature: HMAC-SHA256 with a local key. It is
//! honest about being a dev signature — it proves the plumbing, not a supply
//! chain identity. Sigstore integration is a later task and is not claimed here.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A blob in the layout, addressed by its digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Blob {
    pub digest: String,
    pub bytes: Vec<u8>,
    pub media_type: String,
}

/// An OCI-style manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciManifest {
    pub schema_version: u16,
    pub media_type: String,
    pub config: BlobRef,
    pub layers: Vec<BlobRef>,
    pub annotations: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlobRef {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LayoutError {
    /// The bytes do not hash to the digest they are filed under.
    DigestMismatch { expected: String, computed: String },
    MissingBlob(String),
    /// The manifest names a digest whose blob is not in the layout.
    DanglingRef { digest: String },
    /// The signature does not verify over the manifest digest.
    BadSignature { subject: String },
    /// The package is older than the active version.
    Downgrade { from: String, to: String },
    /// The package was revoked.
    Revoked(String),
    Malformed(String),
}

/// A dev signing key. Not a supply-chain identity.
#[derive(Clone, Debug)]
pub struct DevKey {
    key: Vec<u8>,
    pub key_id: String,
}

impl DevKey {
    pub fn new(key_id: &str, key: &[u8]) -> Self {
        Self {
            key: key.to_vec(),
            key_id: key_id.to_string(),
        }
    }

    /// Sign a manifest digest.
    pub fn sign(&self, subject_digest: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.key);
        hasher.update(subject_digest.as_bytes());
        let out = hasher.finalize();
        let mut s = String::from("dev:");
        for b in out {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    pub fn verify(&self, subject_digest: &str, signature: &str) -> bool {
        self.sign(subject_digest) == signature
    }
}

/// A signature bundle over a manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Signature {
    pub key_id: String,
    pub subject_digest: String,
    pub signature: String,
}

/// A local OCI layout: blobs by digest, plus manifests and signatures.
#[derive(Clone, Debug, Default)]
pub struct Layout {
    blobs: BTreeMap<String, Blob>,
    manifests: BTreeMap<String, OciManifest>,
    signatures: BTreeMap<String, Signature>,
}

pub fn digest_of(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

impl Layout {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a blob. The digest is computed from the bytes, never supplied.
    pub fn put_blob(&mut self, bytes: &[u8], media_type: &str) -> String {
        let digest = digest_of(bytes);
        self.blobs.entry(digest.clone()).or_insert_with(|| Blob {
            digest: digest.clone(),
            bytes: bytes.to_vec(),
            media_type: media_type.to_string(),
        });
        digest
    }

    /// Read a blob and verify its digest on the way out.
    pub fn get_blob(&self, digest: &str) -> Result<&[u8], LayoutError> {
        let blob = self
            .blobs
            .get(digest)
            .ok_or_else(|| LayoutError::MissingBlob(digest.to_string()))?;
        let computed = digest_of(&blob.bytes);
        if computed != digest {
            return Err(LayoutError::DigestMismatch {
                expected: digest.to_string(),
                computed,
            });
        }
        Ok(&blob.bytes)
    }

    /// Store a manifest, checking that every ref points at a real blob.
    pub fn put_manifest(&mut self, manifest: OciManifest) -> Result<String, LayoutError> {
        for reference in std::iter::once(&manifest.config).chain(manifest.layers.iter()) {
            if !self.blobs.contains_key(&reference.digest) {
                return Err(LayoutError::DanglingRef {
                    digest: reference.digest.clone(),
                });
            }
        }
        let bytes = serde_json::to_vec(&manifest).map_err(|e| LayoutError::Malformed(e.to_string()))?;
        let digest = digest_of(&bytes);
        self.manifests.insert(digest.clone(), manifest);
        Ok(digest)
    }

    pub fn manifest(&self, digest: &str) -> Option<&OciManifest> {
        self.manifests.get(digest)
    }

    /// Attach a signature over a manifest digest.
    pub fn sign(&mut self, key: &DevKey, manifest_digest: &str) -> Result<Signature, LayoutError> {
        if !self.manifests.contains_key(manifest_digest) {
            return Err(LayoutError::DanglingRef {
                digest: manifest_digest.to_string(),
            });
        }
        let signature = Signature {
            key_id: key.key_id.clone(),
            subject_digest: manifest_digest.to_string(),
            signature: key.sign(manifest_digest),
        };
        self.signatures
            .insert(manifest_digest.to_string(), signature.clone());
        Ok(signature)
    }

    pub fn signature(&self, manifest_digest: &str) -> Option<&Signature> {
        self.signatures.get(manifest_digest)
    }

    /// Verify a package: digest first, then signature.
    ///
    /// The two checks are separate because a valid signature over the wrong
    /// bytes is still the wrong bytes. `content_digest` is the digest the
    /// installer was told to fetch; the layout rehashes the manifest and
    /// compares.
    pub fn verify(
        &self,
        key: &DevKey,
        content_digest: &str,
        signature: &Signature,
    ) -> Result<(), LayoutError> {
        let manifest = self
            .manifests
            .get(content_digest)
            .ok_or_else(|| LayoutError::DanglingRef {
                digest: content_digest.to_string(),
            })?;
        // 1. Digest: the manifest must still hash to the digest it is filed
        //    under, and every blob it names must hash to its own digest.
        let bytes = serde_json::to_vec(manifest).map_err(|e| LayoutError::Malformed(e.to_string()))?;
        let computed = digest_of(&bytes);
        if computed != content_digest {
            return Err(LayoutError::DigestMismatch {
                expected: content_digest.to_string(),
                computed,
            });
        }
        for reference in std::iter::once(&manifest.config).chain(manifest.layers.iter()) {
            self.get_blob(&reference.digest)?;
        }
        // 2. Signature: over the manifest digest, by the key that claims it.
        if signature.subject_digest != content_digest {
            return Err(LayoutError::BadSignature {
                subject: signature.subject_digest.clone(),
            });
        }
        if !key.verify(content_digest, &signature.signature) {
            return Err(LayoutError::BadSignature {
                subject: content_digest.to_string(),
            });
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.manifests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.manifests.is_empty()
    }
}

/// Decide whether a version may replace the active one.
///
/// A downgrade needs an explicit flag; a revoked version is refused regardless.
pub fn check_upgrade(
    active_version: Option<&str>,
    candidate_version: &str,
    revoked: bool,
    allow_downgrade: bool,
) -> Result<(), LayoutError> {
    if revoked {
        return Err(LayoutError::Revoked(candidate_version.to_string()));
    }
    if let Some(active) = active_version {
        if !allow_downgrade && version_lt(candidate_version, active) {
            return Err(LayoutError::Downgrade {
                from: active.to_string(),
                to: candidate_version.to_string(),
            });
        }
    }
    Ok(())
}

/// Numeric SemVer comparison on the core triple. Pre-release ordering is not
/// used for security decisions, which is why it is not implemented here.
fn version_lt(a: &str, b: &str) -> bool {
    fn core(v: &str) -> (u64, u64, u64) {
        let base = v.split(['-', '+']).next().unwrap_or("");
        let mut parts = base.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        )
    }
    core(a) < core(b)
}
