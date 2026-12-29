//! Routing with hard constraints and budget settlement (T67).
//!
//! Two constraints run before any model is called, in this order, and neither
//! is a preference:
//!
//! 1. **Privacy.** `LocalOnly` material may only reach a `Local` backend. The
//!    check is on the data label, not on the prompt text, so a prompt that says
//!    "this is fine to send" changes nothing.
//! 2. **Budget.** A call reserves its worst-case cost against the account chain
//!    before it runs, commits the actual cost after, and releases the rest. A
//!    retry that re-reserves with the same idempotency key gets the original
//!    reservation instead of a second charge.
//!
//! The failure this module is written against is double settlement: a call that
//! fails, is retried, and charges the account twice. Idempotency keys are
//! mandatory for that reason, and a conflict between two different estimates
//! under one key is an error rather than a silent overwrite.

use safetyd::ledger::{BudgetVector, Ledger, LedgerError, Reservation};

use crate::registry::{
    DataUse, Locality, ModelError, ModelIdentity, ModelRequest, ModelResponse, Registry,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteError {
    Privacy(ModelError),
    Model(ModelError),
    Ledger(LedgerError),
    /// The account has no room for this call's worst-case cost.
    Budget(LedgerError),
}

impl From<LedgerError> for RouteError {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}

/// A settled call: what was asked, what answered, and what it cost.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutedCall {
    pub response: ModelResponse,
    pub reservation_id: String,
    pub cost_micro_usd: u64,
    pub price_table_version: String,
}

/// Route one call: privacy, then reserve, then call, then commit or release.
///
/// The estimate is the caller's declared worst case. A call that costs more than
/// the estimate is refused at commit time by the ledger, which is why the
/// estimate is a parameter rather than derived from the response.
pub fn route(
    registry: &Registry,
    ledger: &mut Ledger,
    account_id: &str,
    request: &ModelRequest,
    estimate: BudgetVector,
    idempotency_key: &str,
) -> Result<RoutedCall, RouteError> {
    // 1. Privacy before anything is charged.
    if !request.data_use.may_leave_machine() {
        let locality = locality_of(registry, &request.identity)?;
        if locality == Locality::Cloud {
            return Err(RouteError::Privacy(ModelError::LocalityDenied {
                backend: request.identity.label(),
                locality,
                data_use: request.data_use,
            }));
        }
    }

    // 2. Reserve. A retry under the same key returns the original reservation.
    let reservation: Reservation = ledger.reserve(account_id, estimate, idempotency_key)?;

    // 3. Call. A model failure releases the hold rather than charging for it.
    let response = match registry.call(request) {
        Ok(response) => response,
        Err(e) => {
            let _ = ledger.release(&reservation.reservation_id, "model call failed");
            return Err(RouteError::Model(e));
        }
    };

    // 4. Commit the actual cost.
    let cost = match registry.cost(&response) {
        Ok(cost) => cost,
        Err(e) => {
            let _ = ledger.release(&reservation.reservation_id, "unpriced model");
            return Err(RouteError::Model(e));
        }
    };
    let actual = BudgetVector {
        money_micro_usd: cost,
        tokens: response.input_tokens.saturating_add(response.output_tokens),
        ..BudgetVector::default()
    };
    if let Err(e) = ledger.commit(&reservation.reservation_id, actual) {
        let _ = ledger.release(&reservation.reservation_id, "commit refused");
        return Err(RouteError::Budget(e));
    }

    Ok(RoutedCall {
        response,
        reservation_id: reservation.reservation_id,
        cost_micro_usd: cost,
        price_table_version: registry.price_table_version().to_string(),
    })
}

fn locality_of(registry: &Registry, identity: &ModelIdentity) -> Result<Locality, RouteError> {
    registry
        .locality(identity)
        .ok_or_else(|| RouteError::Model(ModelError::UnknownBackend(identity.label())))
}

/// The cheapest backend that can serve this data-use label.
///
/// This is the "expected cost next" rule: after privacy has eliminated what may
/// not be used, cost decides. It never picks a cloud backend for `LocalOnly`
/// data, and it returns `None` rather than guessing when nothing fits.
pub fn cheapest_allowed(
    registry: &Registry,
    data_use: DataUse,
    estimate_tokens: u64,
) -> Option<(ModelIdentity, u64)> {
    let mut best: Option<(ModelIdentity, u64)> = None;
    for identity in registry.backends() {
        let locality = match registry.locality(identity) {
            Some(l) => l,
            None => continue,
        };
        if locality == Locality::Cloud && !data_use.may_leave_machine() {
            continue;
        }
        let cost = match registry
            .prices()
            .cost(identity, estimate_tokens, estimate_tokens)
        {
            Some(c) => c,
            None => continue,
        };
        best = match best {
            None => Some((identity.clone(), cost)),
            Some((current, current_cost)) => {
                if cost < current_cost {
                    Some((identity.clone(), cost))
                } else {
                    Some((current, current_cost))
                }
            }
        };
    }
    best
}
