//! Await-human suspend and resume (T56).
//!
//! `await human` is a system call, not a prompt: the instance moves to
//! `WaitingHuman`, its execution resources are released, and the continuation
//! resumes only when a decision arrives. Three properties this module makes
//! true:
//!
//! 1. **Nothing consequential runs while waiting.** A suspended instance has no
//!    usable authority, so a tool call in that window fails.
//! 2. **An approval covers exactly the actions it listed.** Approving a plan of
//!    three actions does not authorize a fourth.
//! 3. **A timeout escalates; it never auto-approves.** The dangerous default
//!    would be to proceed after silence.
//!
//! Attention is a budget: every request, refusal, timeout and ignore spends it,
//! so a loop cannot re-ask forever.

use std::collections::HashMap;

use safetyd::ledger::{BudgetVector, Ledger, LedgerError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AwaitState {
    /// The request is open; the instance is suspended.
    Pending,
    Approved,
    Rejected,
    /// Nobody answered in time. This escalates; it does not approve.
    TimedOut,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AwaitRequest {
    pub request_id: String,
    pub instance_id: String,
    /// The exact action digests the human is approving. Anything not listed is
    /// not approved by this decision.
    pub action_digests: Vec<String>,
    pub opened_at: u64,
    pub deadline: u64,
    pub state: AwaitState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AwaitError {
    UnknownRequest(String),
    AlreadyDecided {
        request: String,
        state: AwaitState,
    },
    /// The action is not among those the human approved.
    NotApproved(String),
    /// The instance is still waiting, so a consequential action must not run.
    StillWaiting(String),
    AttentionExhausted,
    Ledger(String),
}

/// The await registry plus the attention account it spends from.
pub struct Awaits<'a> {
    requests: HashMap<String, AwaitRequest>,
    /// Actions each approved request covers, kept separately so a caller cannot
    /// widen it after the decision.
    approved_actions: HashMap<String, Vec<String>>,
    pub ledger: &'a mut Ledger,
    pub attention_account: String,
}

impl<'a> Awaits<'a> {
    pub fn new(ledger: &'a mut Ledger, attention_account: impl Into<String>) -> Self {
        Self {
            requests: HashMap::new(),
            approved_actions: HashMap::new(),
            ledger,
            attention_account: attention_account.into(),
        }
    }

    /// Open a request. Spends one unit of attention at open time: asking is
    /// itself a cost, so silence loops burn budget rather than time.
    pub fn open(
        &mut self,
        request_id: &str,
        instance_id: &str,
        action_digests: Vec<String>,
        opened_at: u64,
        deadline: u64,
    ) -> Result<&AwaitRequest, AwaitError> {
        let cost = BudgetVector {
            attention: 1,
            ..BudgetVector::default()
        };
        let key = format!("await-open:{request_id}");
        match self.ledger.reserve(&self.attention_account, cost, &key) {
            Ok(r) => {
                let _ = self.ledger.commit(&r.reservation_id, cost);
            }
            Err(LedgerError::BudgetExceeded { .. }) | Err(LedgerError::AccountNotActive { .. }) => {
                return Err(AwaitError::AttentionExhausted)
            }
            Err(e) => return Err(AwaitError::Ledger(format!("{e:?}"))),
        }

        self.requests.insert(
            request_id.to_string(),
            AwaitRequest {
                request_id: request_id.to_string(),
                instance_id: instance_id.to_string(),
                action_digests,
                opened_at,
                deadline,
                state: AwaitState::Pending,
            },
        );
        Ok(self.requests.get(request_id).expect("just inserted"))
    }

    /// A human decision. Only a Pending request can be decided.
    pub fn decide(
        &mut self,
        request_id: &str,
        approve: bool,
        now: u64,
    ) -> Result<&AwaitRequest, AwaitError> {
        let request = self
            .requests
            .get(request_id)
            .ok_or_else(|| AwaitError::UnknownRequest(request_id.to_string()))?;
        if request.state != AwaitState::Pending {
            return Err(AwaitError::AlreadyDecided {
                request: request_id.to_string(),
                state: request.state,
            });
        }
        // A decision after the deadline is a timeout, not an approval: silence
        // must never become consent.
        let state = if now >= request.deadline {
            AwaitState::TimedOut
        } else if approve {
            AwaitState::Approved
        } else {
            AwaitState::Rejected
        };

        let actions = request.action_digests.clone();
        if let Some(r) = self.requests.get_mut(request_id) {
            r.state = state;
        }
        if state == AwaitState::Approved {
            self.approved_actions
                .insert(request_id.to_string(), actions);
        }
        Ok(self.requests.get(request_id).expect("just updated"))
    }

    /// Expire overdue requests. Returns the ids that timed out, so a caller can
    /// escalate them rather than silently dropping them.
    pub fn sweep(&mut self, now: u64) -> Vec<String> {
        let mut timed_out = Vec::new();
        for request in self.requests.values_mut() {
            if request.state == AwaitState::Pending && now >= request.deadline {
                request.state = AwaitState::TimedOut;
                timed_out.push(request.request_id.clone());
            }
        }
        timed_out
    }

    /// May this instance run this action right now?
    ///
    /// This is the gate that stops a suspended instance from acting: while a
    /// request is pending the answer is `StillWaiting`, and an approved request
    /// only covers the actions it listed.
    pub fn may_run(
        &self,
        instance_id: &str,
        action_digest: &str,
    ) -> Result<(), AwaitError> {
        // If any request for this instance is pending, the instance is suspended.
        if let Some(pending) = self
            .requests
            .values()
            .find(|r| r.instance_id == instance_id && r.state == AwaitState::Pending)
        {
            return Err(AwaitError::StillWaiting(pending.request_id.clone()));
        }

        // Otherwise the action needs an approval that lists it.
        for (request_id, actions) in &self.approved_actions {
            if let Some(request) = self.requests.get(request_id) {
                if request.instance_id == instance_id && actions.iter().any(|a| a == action_digest)
                {
                    return Ok(());
                }
            }
        }
        Err(AwaitError::NotApproved(action_digest.to_string()))
    }

    pub fn request(&self, request_id: &str) -> Option<&AwaitRequest> {
        self.requests.get(request_id)
    }

    pub fn len(&self) -> usize {
        self.requests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }
}
