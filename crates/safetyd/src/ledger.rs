//! Budget ledger: reserve, commit, release, with conservation (I2).
//!
//! Rules this module enforces:
//! 1. A reservation never exceeds the remaining amount on the account chain.
//!    A child account cannot copy the parent's budget: every reserve also
//!    consumes the parent's remaining headroom.
//! 2. Concurrent reserves cannot overspend. The ledger is a single writer, so
//!    the check and the debit happen in one step.
//! 3. The same idempotency key returns the original reservation; it never
//!    debits twice.
//! 4. Exhaustion freezes the account; a frozen account refuses new reserves.
//! 5. `committed + released + outstanding_reserved` equals what was reserved.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Integer budget vector. Money is micro-USD; no floating point anywhere.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BudgetVector {
    pub money_micro_usd: u64,
    pub tokens: u64,
    pub time_ms: u64,
    pub spawns: u32,
    pub attention: u32,
}

impl BudgetVector {
    pub fn money(micro_usd: u64) -> Self {
        Self {
            money_micro_usd: micro_usd,
            ..Self::default()
        }
    }

    pub fn tokens(n: u64) -> Self {
        Self {
            tokens: n,
            ..Self::default()
        }
    }

    /// Component-wise addition with saturating overflow.
    pub fn plus(self, other: Self) -> Self {
        Self {
            money_micro_usd: self.money_micro_usd.saturating_add(other.money_micro_usd),
            tokens: self.tokens.saturating_add(other.tokens),
            time_ms: self.time_ms.saturating_add(other.time_ms),
            spawns: self.spawns.saturating_add(other.spawns),
            attention: self.attention.saturating_add(other.attention),
        }
    }

    /// Component-wise subtraction, saturating at zero.
    pub fn minus(self, other: Self) -> Self {
        Self {
            money_micro_usd: self.money_micro_usd.saturating_sub(other.money_micro_usd),
            tokens: self.tokens.saturating_sub(other.tokens),
            time_ms: self.time_ms.saturating_sub(other.time_ms),
            spawns: self.spawns.saturating_sub(other.spawns),
            attention: self.attention.saturating_sub(other.attention),
        }
    }

    /// True when every component of `self` is at most the corresponding
    /// component of `other`.
    pub fn fits_within(self, other: Self) -> bool {
        self.money_micro_usd <= other.money_micro_usd
            && self.tokens <= other.tokens
            && self.time_ms <= other.time_ms
            && self.spawns <= other.spawns
            && self.attention <= other.attention
    }

    pub fn is_zero(self) -> bool {
        self == Self::default()
    }

    /// The component that blocked a reserve, for a precise denial reason.
    pub fn first_exceeded(self, available: Self) -> Option<&'static str> {
        if self.money_micro_usd > available.money_micro_usd {
            Some("money")
        } else if self.tokens > available.tokens {
            Some("tokens")
        } else if self.time_ms > available.time_ms {
            Some("time")
        } else if self.spawns > available.spawns {
            Some("spawns")
        } else if self.attention > available.attention {
            Some("attention")
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Frozen,
    Exhausted,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub account_id: String,
    pub parent_account_id: Option<String>,
    pub owner_principal_id: String,
    pub owner_instance_id: Option<String>,
    pub limits: BudgetVector,
    pub reserved: BudgetVector,
    pub committed: BudgetVector,
    pub released_total: BudgetVector,
    pub status: AccountStatus,
}

impl Account {
    /// What this account may still reserve.
    ///
    /// `released_total` is a record of returned holds, not a consumption: it
    /// must not be subtracted again or the same money would be counted twice.
    /// The invariant is `reserved + committed + available == limits`.
    pub fn available(&self) -> BudgetVector {
        self.limits.minus(self.reserved).minus(self.committed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    Held,
    Committed,
    Released,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Reservation {
    pub reservation_id: String,
    pub account_id: String,
    pub estimate: BudgetVector,
    pub idempotency_key: String,
    pub status: ReservationStatus,
    pub actual: Option<BudgetVector>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LedgerError {
    UnknownAccount(String),
    AccountNotActive {
        account_id: String,
        status: AccountStatus,
    },
    BudgetExceeded {
        account_id: String,
        dimension: &'static str,
        requested: u64,
        available: u64,
    },
    UnknownReservation(String),
    ReservationNotHeld(String),
    IdempotencyConflict {
        key: String,
        existing: String,
        requested: BudgetVector,
    },
}

/// Single-writer ledger. Every mutation checks and debits in one step.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    accounts: HashMap<String, Account>,
    reservations: HashMap<String, Reservation>,
    by_idempotency: HashMap<String, String>,
    next_reservation: u64,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a root account with a limit.
    pub fn open_root(&mut self, account_id: &str, owner: &str, limits: BudgetVector) -> &Account {
        let account = Account {
            account_id: account_id.to_string(),
            parent_account_id: None,
            owner_principal_id: owner.to_string(),
            owner_instance_id: None,
            limits,
            reserved: BudgetVector::default(),
            committed: BudgetVector::default(),
            released_total: BudgetVector::default(),
            status: AccountStatus::Active,
        };
        self.accounts.insert(account_id.to_string(), account);
        self.accounts.get(account_id).expect("just inserted")
    }

    /// Open a child account. Its limit is capped by the parent's remaining
    /// headroom at creation, but the real guarantee is enforced per reserve:
    /// every reserve also debits the parent chain.
    pub fn open_child(
        &mut self,
        account_id: &str,
        parent_id: &str,
        owner: &str,
        instance: Option<&str>,
        limits: BudgetVector,
    ) -> Result<&Account, LedgerError> {
        let parent = self
            .accounts
            .get(parent_id)
            .ok_or_else(|| LedgerError::UnknownAccount(parent_id.to_string()))?;
        let parent_available = parent.available();
        let capped = BudgetVector {
            money_micro_usd: limits.money_micro_usd.min(parent_available.money_micro_usd),
            tokens: limits.tokens.min(parent_available.tokens),
            time_ms: limits.time_ms.min(parent_available.time_ms),
            spawns: limits.spawns.min(parent_available.spawns),
            attention: limits.attention.min(parent_available.attention),
        };
        let account = Account {
            account_id: account_id.to_string(),
            parent_account_id: Some(parent_id.to_string()),
            owner_principal_id: owner.to_string(),
            owner_instance_id: instance.map(str::to_string),
            limits: capped,
            reserved: BudgetVector::default(),
            committed: BudgetVector::default(),
            released_total: BudgetVector::default(),
            status: AccountStatus::Active,
        };
        self.accounts.insert(account_id.to_string(), account);
        Ok(self.accounts.get(account_id).expect("just inserted"))
    }

    pub fn account(&self, account_id: &str) -> Option<&Account> {
        self.accounts.get(account_id)
    }

    /// Every account, for status views. Order is not guaranteed; callers sort.
    pub fn accounts(&self) -> impl Iterator<Item = &Account> {
        self.accounts.values()
    }

    pub fn reservation(&self, reservation_id: &str) -> Option<&Reservation> {
        self.reservations.get(reservation_id)
    }

    /// Reserve against an account and its whole parent chain.
    pub fn reserve(
        &mut self,
        account_id: &str,
        estimate: BudgetVector,
        idempotency_key: &str,
    ) -> Result<Reservation, LedgerError> {
        // Idempotency first: a replay returns the original reservation.
        if let Some(existing_id) = self.by_idempotency.get(idempotency_key) {
            let existing = self
                .reservations
                .get(existing_id)
                .expect("index points at a reservation")
                .clone();
            if existing.estimate != estimate || existing.account_id != account_id {
                return Err(LedgerError::IdempotencyConflict {
                    key: idempotency_key.to_string(),
                    existing: existing.reservation_id.clone(),
                    requested: estimate,
                });
            }
            return Ok(existing);
        }

        // The chain must be active and must have room at every level.
        let chain = self.chain_ids(account_id)?;
        for id in &chain {
            let account = self
                .accounts
                .get(id)
                .ok_or_else(|| LedgerError::UnknownAccount(id.clone()))?;
            if account.status != AccountStatus::Active {
                return Err(LedgerError::AccountNotActive {
                    account_id: id.clone(),
                    status: account.status,
                });
            }
            let available = account.available();
            if let Some(dimension) = estimate.first_exceeded(available) {
                let (requested, avail) = component(estimate, available, dimension);
                return Err(LedgerError::BudgetExceeded {
                    account_id: id.clone(),
                    dimension,
                    requested,
                    available: avail,
                });
            }
        }

        // Debit the reservation at every level of the chain.
        for id in &chain {
            if let Some(account) = self.accounts.get_mut(id) {
                account.reserved = account.reserved.plus(estimate);
            }
        }

        self.next_reservation += 1;
        let reservation = Reservation {
            reservation_id: format!("res-{:016x}", self.next_reservation),
            account_id: account_id.to_string(),
            estimate,
            idempotency_key: idempotency_key.to_string(),
            status: ReservationStatus::Held,
            actual: None,
        };
        self.reservations
            .insert(reservation.reservation_id.clone(), reservation.clone());
        self.by_idempotency
            .insert(idempotency_key.to_string(), reservation.reservation_id.clone());
        Ok(reservation)
    }

    /// Commit a reservation with the actual cost. The difference between the
    /// estimate and the actual is released back along the chain.
    pub fn commit(
        &mut self,
        reservation_id: &str,
        actual: BudgetVector,
    ) -> Result<Reservation, LedgerError> {
        let reservation = self
            .reservations
            .get(reservation_id)
            .cloned()
            .ok_or_else(|| LedgerError::UnknownReservation(reservation_id.to_string()))?;
        if reservation.status != ReservationStatus::Held {
            return Err(LedgerError::ReservationNotHeld(reservation_id.to_string()));
        }
        // Committing more than the estimate would break conservation, so the
        // caller must reserve enough up front.
        if !actual.fits_within(reservation.estimate) {
            return Err(LedgerError::BudgetExceeded {
                account_id: reservation.account_id.clone(),
                dimension: "actual-over-estimate",
                requested: actual.tokens.max(actual.money_micro_usd),
                available: reservation.estimate.tokens.max(reservation.estimate.money_micro_usd),
            });
        }
        let chain = self.chain_ids(&reservation.account_id)?;
        let refund = reservation.estimate.minus(actual);
        for id in &chain {
            if let Some(account) = self.accounts.get_mut(id) {
                account.reserved = account.reserved.minus(reservation.estimate);
                account.committed = account.committed.plus(actual);
                account.released_total = account.released_total.plus(refund);
            }
        }
        if let Some(r) = self.reservations.get_mut(reservation_id) {
            r.status = ReservationStatus::Committed;
            r.actual = Some(actual);
        }
        // Exhaustion is a status change, not an error: the next reserve fails
        // with a precise reason.
        self.refresh_status(&reservation.account_id);
        Ok(self
            .reservations
            .get(reservation_id)
            .expect("just committed")
            .clone())
    }

    /// Release a held reservation in full: nothing was consumed.
    pub fn release(
        &mut self,
        reservation_id: &str,
        _reason: &str,
    ) -> Result<Reservation, LedgerError> {
        let reservation = self
            .reservations
            .get(reservation_id)
            .cloned()
            .ok_or_else(|| LedgerError::UnknownReservation(reservation_id.to_string()))?;
        if reservation.status != ReservationStatus::Held {
            return Err(LedgerError::ReservationNotHeld(reservation_id.to_string()));
        }
        let chain = self.chain_ids(&reservation.account_id)?;
        for id in &chain {
            if let Some(account) = self.accounts.get_mut(id) {
                account.reserved = account.reserved.minus(reservation.estimate);
                account.released_total = account.released_total.plus(reservation.estimate);
            }
        }
        if let Some(r) = self.reservations.get_mut(reservation_id) {
            r.status = ReservationStatus::Released;
            r.actual = Some(BudgetVector::default());
        }
        Ok(self
            .reservations
            .get(reservation_id)
            .expect("just released")
            .clone())
    }

    /// Freeze an account: new reserves fail, running work keeps its holds.
    pub fn freeze(&mut self, account_id: &str) -> Result<(), LedgerError> {
        let account = self
            .accounts
            .get_mut(account_id)
            .ok_or_else(|| LedgerError::UnknownAccount(account_id.to_string()))?;
        account.status = AccountStatus::Frozen;
        Ok(())
    }

    pub fn unfreeze(&mut self, account_id: &str) -> Result<(), LedgerError> {
        let account = self
            .accounts
            .get_mut(account_id)
            .ok_or_else(|| LedgerError::UnknownAccount(account_id.to_string()))?;
        if account.status == AccountStatus::Frozen {
            account.status = AccountStatus::Active;
        }
        Ok(())
    }

    fn refresh_status(&mut self, account_id: &str) {
        if let Some(account) = self.accounts.get_mut(account_id) {
            if account.status == AccountStatus::Active && account.available().is_zero() {
                account.status = AccountStatus::Exhausted;
            }
        }
    }

    /// The account followed by its ancestors.
    fn chain_ids(&self, account_id: &str) -> Result<Vec<String>, LedgerError> {
        let mut chain = Vec::new();
        let mut current = Some(account_id.to_string());
        while let Some(id) = current {
            let account = self
                .accounts
                .get(&id)
                .ok_or_else(|| LedgerError::UnknownAccount(id.clone()))?;
            chain.push(id.clone());
            current = account.parent_account_id.clone();
        }
        Ok(chain)
    }
}

fn component(requested: BudgetVector, available: BudgetVector, dimension: &str) -> (u64, u64) {
    match dimension {
        "money" => (requested.money_micro_usd, available.money_micro_usd),
        "tokens" => (requested.tokens, available.tokens),
        "time" => (requested.time_ms, available.time_ms),
        "spawns" => (requested.spawns as u64, available.spawns as u64),
        "attention" => (requested.attention as u64, available.attention as u64),
        _ => (0, 0),
    }
}
