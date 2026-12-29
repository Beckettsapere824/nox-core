//! Approval tokens (design/03 §5.3, I5).
//!
//! A token is bound to the digest of the exact action it approves. Approving
//! action A cannot authorize action B; changing a parameter changes the digest
//! and invalidates the token; a token is single-use and expires.
//!
//! Nothing here is a bearer string the agent could copy: the agent receives a
//! token id, and only the book can decide whether it is valid for an action.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApprovalToken {
    pub token_id: String,
    /// Digest of the action, its parameters, capability and budget impact.
    pub action_digest: String,
    pub requested_by: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub status: TokenStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Consumed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApprovalError {
    UnknownToken(String),
    AlreadyDecided(String),
    Expired(String),
    DigestMismatch {
        token: String,
        approved: String,
        presented: String,
    },
    Rejected(String),
}

/// The approval queue. One book per safetyd; single writer.
#[derive(Clone, Debug, Default)]
pub struct ApprovalBook {
    tokens: HashMap<String, ApprovalToken>,
    next_id: u64,
    /// Current wall-clock second, injected so tests can control expiry.
    now: u64,
}

impl ApprovalBook {
    pub fn new(now: u64) -> Self {
        Self {
            tokens: HashMap::new(),
            next_id: 0,
            now,
        }
    }

    pub fn set_now(&mut self, now: u64) {
        self.now = now;
    }

    /// Queue an approval request for an exact action digest.
    ///
    /// Token ids are globally unique: the counter alone repeats across books,
    /// which made two tests in the same process collide.
    pub fn request(
        &mut self,
        action_digest: &str,
        requested_by: &str,
        ttl_seconds: u64,
    ) -> ApprovalToken {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        self.next_id += 1;
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let token = ApprovalToken {
            token_id: format!("appr-{:016x}-{:016x}", self.next_id, serial),
            action_digest: action_digest.to_string(),
            requested_by: requested_by.to_string(),
            issued_at: self.now,
            expires_at: self.now + ttl_seconds,
            status: TokenStatus::Pending,
        };
        self.tokens.insert(token.token_id.clone(), token.clone());
        token
    }

    /// A human decision. The digest recorded here is the digest the human saw;
    /// a later execution must present the same digest.
    pub fn decide(
        &mut self,
        token_id: &str,
        approved: bool,
        seen_digest: &str,
    ) -> Result<ApprovalToken, ApprovalError> {
        let token = self
            .tokens
            .get(token_id)
            .ok_or_else(|| ApprovalError::UnknownToken(token_id.to_string()))?
            .clone();
        if token.status != TokenStatus::Pending {
            return Err(ApprovalError::AlreadyDecided(token_id.to_string()));
        }
        if self.now >= token.expires_at {
            if let Some(t) = self.tokens.get_mut(token_id) {
                t.status = TokenStatus::Expired;
            }
            return Err(ApprovalError::Expired(token_id.to_string()));
        }
        if token.action_digest != seen_digest {
            return Err(ApprovalError::DigestMismatch {
                token: token_id.to_string(),
                approved: token.action_digest.clone(),
                presented: seen_digest.to_string(),
            });
        }
        let status = if approved {
            TokenStatus::Approved
        } else {
            TokenStatus::Rejected
        };
        if let Some(t) = self.tokens.get_mut(token_id) {
            t.status = status;
        }
        Ok(self.tokens.get(token_id).expect("just updated").clone())
    }

    /// Consume an approved token for an execution presenting this digest.
    ///
    /// This is the only path that says "yes, this exact action was approved".
    pub fn consume(
        &mut self,
        token_id: &str,
        presented_digest: &str,
    ) -> Result<ApprovalToken, ApprovalError> {
        let token = self
            .tokens
            .get(token_id)
            .ok_or_else(|| ApprovalError::UnknownToken(token_id.to_string()))?
            .clone();
        match token.status {
            TokenStatus::Approved => {}
            TokenStatus::Rejected => return Err(ApprovalError::Rejected(token_id.to_string())),
            TokenStatus::Consumed => return Err(ApprovalError::AlreadyDecided(token_id.to_string())),
            TokenStatus::Expired => return Err(ApprovalError::Expired(token_id.to_string())),
            TokenStatus::Pending => {
                return Err(ApprovalError::AlreadyDecided(format!(
                    "{token_id} is still pending"
                )))
            }
        }
        if self.now >= token.expires_at {
            if let Some(t) = self.tokens.get_mut(token_id) {
                t.status = TokenStatus::Expired;
            }
            return Err(ApprovalError::Expired(token_id.to_string()));
        }
        if token.action_digest != presented_digest {
            return Err(ApprovalError::DigestMismatch {
                token: token_id.to_string(),
                approved: token.action_digest.clone(),
                presented: presented_digest.to_string(),
            });
        }
        if let Some(t) = self.tokens.get_mut(token_id) {
            t.status = TokenStatus::Consumed;
        }
        Ok(self.tokens.get(token_id).expect("just updated").clone())
    }

    /// Is this exact action digest approved and still consumable?
    pub fn is_approved(&self, action_digest: &str) -> bool {
        self.tokens.values().any(|t| {
            t.status == TokenStatus::Approved
                && t.action_digest == action_digest
                && self.now < t.expires_at
        })
    }

    pub fn token(&self, token_id: &str) -> Option<&ApprovalToken> {
        self.tokens.get(token_id)
    }

    /// Expire everything past its deadline. Returns the ids that expired.
    pub fn sweep_expired(&mut self) -> Vec<String> {
        let now = self.now;
        let mut expired = Vec::new();
        for token in self.tokens.values_mut() {
            if matches!(token.status, TokenStatus::Pending | TokenStatus::Approved)
                && now >= token.expires_at
            {
                token.status = TokenStatus::Expired;
                expired.push(token.token_id.clone());
            }
        }
        expired
    }
}

/// Canonical digest of an action and its parameters. Changing any parameter
/// changes the digest, which is what invalidates an old approval.
pub fn action_digest(parts: &[(&str, &str)]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut sorted: Vec<_> = parts.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v) in sorted {
        hasher.update(k.as_bytes());
        hasher.update([0u8]);
        hasher.update(v.as_bytes());
        hasher.update([0u8]);
    }
    let out = hasher.finalize();
    let mut s = String::from("sha256:");
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_changes_when_a_parameter_changes() {
        let a = action_digest(&[("tool", "mail.send"), ("to", "a@example.com")]);
        let b = action_digest(&[("tool", "mail.send"), ("to", "b@example.com")]);
        assert_ne!(a, b);
        // Order of parts does not matter.
        let c = action_digest(&[("to", "a@example.com"), ("tool", "mail.send")]);
        assert_eq!(a, c);
    }
}
