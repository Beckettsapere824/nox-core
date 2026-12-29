//! T67: privacy precedes budget, the actual cost is settled not the estimate, a
//! retry under one key is charged once, and a failed call releases its hold.

use modeld::registry::{
    ByokCloudBackend, DataUse, MockBackend, ModelIdentity, ModelRequest, Price, PriceTable,
    Registry,
};
use modeld::routing::{cheapest_allowed, route, RouteError};
use safetyd::ledger::{BudgetVector, Ledger, LedgerError};

fn local() -> ModelIdentity {
    ModelIdentity::new("local", "small", "1")
}

fn cloud() -> ModelIdentity {
    ModelIdentity::new("vendor", "large", "2026-12")
}

fn registry() -> Registry {
    let prices = PriceTable::new("prices-2026-12")
        .with(
            &local(),
            Price {
                input_micro_usd_per_1k: 100,
                output_micro_usd_per_1k: 200,
            },
        )
        .with(
            &cloud(),
            Price {
                input_micro_usd_per_1k: 3_000,
                output_micro_usd_per_1k: 9_000,
            },
        );
    let mut registry = Registry::new(prices);
    registry.register(Box::new(MockBackend::new(local())));
    registry.register(Box::new(ByokCloudBackend::new(cloud(), "NOX_TEST_CLOUD_KEY")));
    registry
}

fn request(identity: ModelIdentity, data_use: DataUse, prompt: &str) -> ModelRequest {
    ModelRequest {
        request_id: "req-1".to_string(),
        identity,
        prompt: prompt.to_string(),
        data_use,
        max_output_tokens: 256,
    }
}

fn ledger() -> Ledger {
    let mut ledger = Ledger::new();
    ledger.open_root(
        "acct-root",
        "p-thinking",
        BudgetVector {
            money_micro_usd: 100_000,
            tokens: 1_000_000,
            ..BudgetVector::default()
        },
    );
    ledger
}

fn committed(ledger: &Ledger) -> u64 {
    ledger.account("acct-root").unwrap().committed.money_micro_usd
}

#[test]
fn routing_settles_the_actual_cost_not_the_estimate() {
    let registry = registry();
    let mut ledger = ledger();
    let estimate = BudgetVector {
        money_micro_usd: 1_000,
        tokens: 10_000,
        ..BudgetVector::default()
    };
    let routed = route(
        &registry,
        &mut ledger,
        "acct-root",
        &request(local(), DataUse::LocalOnly, "count the tokens"),
        estimate,
        "idem-1",
    )
    .unwrap();

    assert_eq!(routed.price_table_version, "prices-2026-12");
    assert!(routed.cost_micro_usd > 0);
    assert_eq!(committed(&ledger), routed.cost_micro_usd);
    assert!(
        committed(&ledger) < estimate.money_micro_usd,
        "the unused estimate is released"
    );
    assert_eq!(
        ledger.account("acct-root").unwrap().reserved,
        BudgetVector::default(),
        "no hold survives a settled call"
    );
}

#[test]
fn a_retry_under_the_same_key_is_charged_once() {
    // T67 bug confirmation: a retry after a failure reserved again, so a failed
    // call cost twice. The idempotency key is mandatory for that reason.
    let registry = registry();
    let mut ledger = ledger();
    let estimate = BudgetVector {
        money_micro_usd: 1_000,
        tokens: 10_000,
        ..BudgetVector::default()
    };
    let first = route(
        &registry,
        &mut ledger,
        "acct-root",
        &request(local(), DataUse::LocalOnly, "hello"),
        estimate,
        "idem-retry",
    )
    .unwrap();
    let second = route(
        &registry,
        &mut ledger,
        "acct-root",
        &request(local(), DataUse::LocalOnly, "hello"),
        estimate,
        "idem-retry",
    );

    // The ledger refuses to commit a settled reservation twice, so the retry
    // fails instead of charging again.
    assert!(second.is_err(), "a settled reservation cannot be committed again");
    assert_eq!(committed(&ledger), first.cost_micro_usd);
}

#[test]
fn a_failed_model_call_releases_the_hold() {
    let mut registry = Registry::new(PriceTable::new("prices-1"));
    registry.register(Box::new(ByokCloudBackend::new(
        cloud(),
        "NOX_TEST_MISSING_KEY",
    )));
    let mut ledger = ledger();
    let estimate = BudgetVector {
        money_micro_usd: 5_000,
        tokens: 10_000,
        ..BudgetVector::default()
    };
    let err = route(
        &registry,
        &mut ledger,
        "acct-root",
        &request(cloud(), DataUse::CloudAllowed, "hello"),
        estimate,
        "idem-fail",
    )
    .unwrap_err();
    assert!(matches!(err, RouteError::Model(_)));
    assert_eq!(committed(&ledger), 0, "nothing was charged");
    assert_eq!(
        ledger.account("acct-root").unwrap().reserved,
        BudgetVector::default(),
        "the hold was released"
    );
}

#[test]
fn an_exhausted_budget_refuses_a_new_call() {
    let mut ledger = Ledger::new();
    ledger.open_root("acct-small", "p-thinking", BudgetVector::money(100));
    let registry = registry();
    let err = route(
        &registry,
        &mut ledger,
        "acct-small",
        &request(local(), DataUse::LocalOnly, "hello"),
        BudgetVector::money(1_000),
        "idem-broke",
    )
    .unwrap_err();
    match err {
        RouteError::Ledger(LedgerError::BudgetExceeded { dimension, .. }) => {
            assert_eq!(dimension, "money");
        }
        other => panic!("expected a budget refusal, got {other:?}"),
    }
    assert_eq!(ledger.account("acct-small").unwrap().committed, BudgetVector::default());
}

#[test]
fn privacy_is_checked_before_the_budget_is_touched() {
    let mut registry = Registry::new(PriceTable::new("prices-1").with(
        &cloud(),
        Price {
            input_micro_usd_per_1k: 1,
            output_micro_usd_per_1k: 1,
        },
    ));
    registry.register(Box::new(ByokCloudBackend::new(cloud(), "NOX_TEST_KEY")));
    let mut ledger = ledger();
    // The estimate is far larger than the account, so if budget were checked
    // first this would fail with BudgetExceeded instead of Privacy.
    let err = route(
        &registry,
        &mut ledger,
        "acct-root",
        &request(cloud(), DataUse::LocalOnly, "private"),
        BudgetVector::money(u64::MAX),
        "idem-privacy",
    )
    .unwrap_err();
    assert!(matches!(err, RouteError::Privacy(_)));
    assert_eq!(committed(&ledger), 0);
}

#[test]
fn the_cheapest_allowed_backend_respects_privacy() {
    let registry = registry();
    let local_only = cheapest_allowed(&registry, DataUse::LocalOnly, 1_000).unwrap();
    assert_eq!(local_only.0, local());

    // The local mock is cheaper than the cloud price even when cloud is allowed.
    let cloud_ok = cheapest_allowed(&registry, DataUse::CloudAllowed, 1_000).unwrap();
    assert_eq!(cloud_ok.0, local());
}
