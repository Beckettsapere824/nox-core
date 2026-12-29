//! Real-run check for T67: privacy precedes budget, the actual cost is settled,
//! a retry under one key is charged once, and a failed call releases its hold.
//!
//! `--budget-first` reproduces the bug: the budget is reserved before the
//! privacy check, so `LocalOnly` data against a cloud backend holds money and
//! then reports a budget error instead of a privacy refusal.
//!
//! Usage: modeld-routing-demo [--budget-first]

use std::process::ExitCode;

use modeld::registry::{
    ByokCloudBackend, DataUse, MockBackend, ModelIdentity, ModelRequest, Price, PriceTable,
    Registry,
};
use modeld::routing::{cheapest_allowed, route};
use safetyd::ledger::{BudgetVector, Ledger};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let budget_first = args.iter().any(|a| a == "--budget-first");
    match run(budget_first) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main_ledger(limit: u64) -> Ledger {
    let mut ledger = Ledger::new();
    ledger.open_root(
        "acct-root",
        "p-thinking",
        BudgetVector {
            money_micro_usd: limit,
            tokens: 1_000_000,
            ..BudgetVector::default()
        },
    );
    ledger
}

fn run(budget_first: bool) -> Result<(), String> {
    let local = ModelIdentity::new("local", "small", "1");
    let cloud = ModelIdentity::new("vendor", "large", "2026-12");
    let prices = PriceTable::new("prices-2026-12")
        .with(
            &local,
            Price {
                input_micro_usd_per_1k: 100,
                output_micro_usd_per_1k: 200,
            },
        )
        .with(
            &cloud,
            Price {
                input_micro_usd_per_1k: 3_000,
                output_micro_usd_per_1k: 9_000,
            },
        );
    let mut registry = Registry::new(prices);
    registry.register(Box::new(MockBackend::new(local.clone())));
    registry.register(Box::new(ByokCloudBackend::new(
        cloud.clone(),
        "NOX_TEST_CLOUD_KEY",
    )));

    println!("mode: {}", if budget_first { "budget-first (buggy)" } else { "privacy-first" });

    let request = |identity: &ModelIdentity, data_use: DataUse| ModelRequest {
        request_id: "req-1".to_string(),
        identity: identity.clone(),
        prompt: "summarize the build failure".to_string(),
        data_use,
        max_output_tokens: 256,
    };
    let estimate = BudgetVector {
        money_micro_usd: 1_000,
        tokens: 10_000,
        ..BudgetVector::default()
    };

    // 1. A normal local call: the actual cost is settled, the estimate released.
    let mut ledger = main_ledger(100_000);
    let routed = route(
        &registry,
        &mut ledger,
        "acct-root",
        &request(&local, DataUse::LocalOnly),
        estimate,
        "idem-1",
    )
    .map_err(|e| format!("{e:?}"))?;
    println!("cost_micro_usd: {}", routed.cost_micro_usd);
    println!("price_table_version: {}", routed.price_table_version);
    println!(
        "committed: {} of {} estimated",
        ledger.account("acct-root").unwrap().committed.money_micro_usd,
        estimate.money_micro_usd
    );
    println!(
        "hold_released: {}",
        ledger.account("acct-root").unwrap().reserved.is_zero()
    );

    // 2. A retry under the same key.
    let before = ledger.account("acct-root").unwrap().committed.money_micro_usd;
    let retry = route(
        &registry,
        &mut ledger,
        "acct-root",
        &request(&local, DataUse::LocalOnly),
        estimate,
        "idem-1",
    );
    println!(
        "retry_refused: {} committed_unchanged: {}",
        retry.is_err(),
        ledger.account("acct-root").unwrap().committed.money_micro_usd == before
    );

    // 3. Privacy against a cloud backend, with an estimate larger than the
    //    account. Privacy-first reports a privacy refusal; budget-first reports
    //    a budget error and leaves a hold behind.
    let mut ledger = main_ledger(100);
    let huge = BudgetVector::money(1_000_000);
    let outcome = if budget_first {
        // The bug: reserve first, then discover the privacy problem.
        let reservation = ledger
            .reserve("acct-root", huge, "idem-privacy")
            .map_err(|e| format!("{e:?}"));
        match reservation {
            Ok(_) => "budget_error_before_privacy".to_string(),
            Err(e) => format!("{e:?}"),
        }
    } else {
        match route(
            &registry,
            &mut ledger,
            "acct-root",
            &request(&cloud, DataUse::LocalOnly),
            huge,
            "idem-privacy",
        ) {
            Ok(_) => "accepted (wrong)".to_string(),
            Err(e) => format!("{e:?}"),
        }
    };
    println!("local_only_to_cloud: {outcome}");
    println!(
        "committed_after_privacy: {}",
        ledger.account("acct-root").unwrap().committed.money_micro_usd
    );

    // 4. A failed call releases its hold.
    let mut registry_missing = Registry::new(PriceTable::new("prices-1"));
    registry_missing.register(Box::new(ByokCloudBackend::new(
        cloud.clone(),
        "NOX_TEST_MISSING_KEY",
    )));
    let mut ledger = main_ledger(100_000);
    let failed = route(
        &registry_missing,
        &mut ledger,
        "acct-root",
        &request(&cloud, DataUse::CloudAllowed),
        estimate,
        "idem-fail",
    );
    println!("missing_key_refused: {}", failed.is_err());
    println!(
        "hold_after_failure: {} committed: {}",
        ledger.account("acct-root").unwrap().reserved.money_micro_usd,
        ledger.account("acct-root").unwrap().committed.money_micro_usd
    );

    // 5. Expected cost after privacy: the cheapest allowed backend.
    println!(
        "cheapest_local_only: {:?}",
        cheapest_allowed(&registry, DataUse::LocalOnly, 1_000).map(|(i, c)| (i.label(), c))
    );

    // 6. Identity substitution: a backend that answers as another model.
    use modeld::registry::Backend;
    let substituting = MockBackend::new(local.clone()).substituting(cloud.clone());
    println!(
        "backend_reports: {}",
        substituting
            .call(&request(&local, DataUse::LocalOnly))
            .map_err(|e| format!("{e:?}"))?
            .identity
            .label()
    );
    let mut substituting_registry = Registry::new(PriceTable::new("prices-1").with(
        &local,
        Price {
            input_micro_usd_per_1k: 1,
            output_micro_usd_per_1k: 1,
        },
    ));
    substituting_registry.register(Box::new(substituting));
    let mut ledger = main_ledger(100_000);
    let substituted = route(
        &substituting_registry,
        &mut ledger,
        "acct-root",
        &request(&local, DataUse::LocalOnly),
        estimate,
        "idem-sub",
    );
    println!("substitution_refused: {}", substituted.is_err());
    println!(
        "substituted_call_charged: {}",
        ledger.account("acct-root").unwrap().committed.money_micro_usd
    );

    Ok(())
}
