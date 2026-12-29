//! Credential boundary (T72).
//!
//! A credential never enters the agent, the worker, an environment variable, a
//! log line, or a file in the workspace. The agent holds a *placeholder*; the
//! broker swaps the placeholder for the real secret at the moment it makes the
//! outbound call, and the swap is the only place the secret exists in memory.
//!
//! The test that matters is a search: after a run, the real secret must not
//! appear in the workspace, the process environment, or the audit trail. This
//! module makes that searchable by construction — `Vault::redact` is applied to
//! everything the broker records, and `Vault::leaked` scans a body of text for
//! the real value.
//!
//! Revocation is immediate: after `revoke`, a placeholder no longer resolves and
//! the next call fails rather than falling back to a stale cached value.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A stored credential. The value is held here and nowhere else.
#[derive(Clone, Debug)]
struct Secret {
    value: String,
    /// Which principal may use it.
    owner: String,
    revoked: bool,
}

/// A handle the agent is allowed to hold. It is not the secret.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Placeholder {
    pub name: String,
    /// The text the agent puts in a request, e.g. `${secret:openai}`.
    pub token: String,
}

impl Placeholder {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            token: format!("${{secret:{name}}}"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaultError {
    Unknown(String),
    Revoked(String),
    /// The caller is not the credential's owner.
    NotOwner { name: String, caller: String },
    /// The placeholder did not appear in the request, so injection would be a
    /// no-op; reported rather than silently sending the literal placeholder.
    PlaceholderAbsent { token: String },
}

/// The vault. Holds secrets, injects them, redacts them, and can prove a body of
/// text does not contain one.
#[derive(Clone, Debug, Default)]
pub struct Vault {
    secrets: BTreeMap<String, Secret>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a secret for an owner. Returns the placeholder the agent may hold.
    pub fn store(&mut self, name: &str, value: &str, owner: &str) -> Placeholder {
        self.secrets.insert(
            name.to_string(),
            Secret {
                value: value.to_string(),
                owner: owner.to_string(),
                revoked: false,
            },
        );
        Placeholder::new(name)
    }

    /// Revoke. The next resolution fails.
    pub fn revoke(&mut self, name: &str) -> bool {
        match self.secrets.get_mut(name) {
            Some(secret) => {
                secret.revoked = true;
                true
            }
            None => false,
        }
    }

    pub fn is_revoked(&self, name: &str) -> bool {
        self.secrets.get(name).map(|s| s.revoked).unwrap_or(false)
    }

    /// Replace the placeholder in `body` with the real value, for the owner only.
    ///
    /// The returned string is the only copy that should ever leave this module,
    /// and the caller must not log it.
    pub fn inject(
        &self,
        placeholder: &Placeholder,
        caller: &str,
        body: &str,
    ) -> Result<String, VaultError> {
        let secret = self
            .secrets
            .get(&placeholder.name)
            .ok_or_else(|| VaultError::Unknown(placeholder.name.clone()))?;
        if secret.revoked {
            return Err(VaultError::Revoked(placeholder.name.clone()));
        }
        if secret.owner != caller {
            return Err(VaultError::NotOwner {
                name: placeholder.name.clone(),
                caller: caller.to_string(),
            });
        }
        if !body.contains(&placeholder.token) {
            return Err(VaultError::PlaceholderAbsent {
                token: placeholder.token.clone(),
            });
        }
        Ok(body.replace(&placeholder.token, &secret.value))
    }

    /// Remove every stored secret value from a string. Applied to anything the
    /// broker records.
    pub fn redact(&self, body: &str) -> String {
        let mut out = body.to_string();
        for secret in self.secrets.values() {
            if !secret.value.is_empty() {
                out = out.replace(&secret.value, "[redacted]");
            }
        }
        out
    }

    /// The names of secrets whose real value appears in `body`.
    ///
    /// This is the leak check: after a run, call it on the workspace, the audit
    /// log and the environment, and require an empty result.
    pub fn leaked(&self, body: &str) -> Vec<String> {
        self.secrets
            .values()
            .filter(|s| !s.value.is_empty() && body.contains(&s.value))
            .map(|s| s.owner.clone())
            .collect()
    }

    /// The environment as the agent sees it: every variable whose value is a
    /// stored secret is reported by name only.
    pub fn leaked_in_environment(&self) -> Vec<String> {
        let mut found = Vec::new();
        for (key, value) in std::env::vars() {
            if self
                .secrets
                .values()
                .any(|s| !s.value.is_empty() && s.value == value)
            {
                found.push(key);
            }
        }
        found
    }

    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }
}
