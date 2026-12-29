//! Real-run check for T68: record real model calls, then replay the episode
//! without calling a model and compare the outputs and the recorded cost.
//!
//! `--no-cost` reproduces the bug: a record is written without its cost, so
//! replay cannot price it and a budget check in replay would pass for free.
//!
//! Usage: modeld-oracle-demo [--no-cost]

use std::collections::BTreeMap;
use std::process::ExitCode;

use modeld::oracle::{Oracle, OracleRecord, StepFault};
use modeld::registry::{
    DataUse, MockBackend, ModelIdentity, ModelRequest, ModelResponse, Price, PriceTable, Registry,
};
use modeld::routing::route;
use safetyd::ledger::{BudgetVector, Ledger};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let no_cost = args.iter().any(|a| a == "--no-cost");
    match run(no_cost) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(no_cost: bool) -> Result<(), String> {
    let identity = ModelIdentity::new("local", "small", "1");
    let prices = PriceTable::new("prices-2026-12").with(
        &identity,
        Price {
            input_micro_usd_per_1k: 1_000,
            output_micro_usd_per_1k: 2_000,
        },
    );
    let mut registry = Registry::new(prices);
    registry.register(Box::new(MockBackend::new(identity.clone())));

    let mut ledger = Ledger::new();
    ledger.open_root(
        "acct-root",
        "p-thinking",
        BudgetVector {
            money_micro_usd: 1_000_000,
            tokens: 1_000_000,
            ..BudgetVector::default()
        },
    );

    println!("mode: {}", if no_cost { "no-cost (buggy)" } else { "full-record" });

    let mut oracle = Oracle::new();
    let mut prompts = BTreeMap::new();
    let mut live_outputs = Vec::new();

    for i in 0..3 {
        let prompt = format!("step {i}: summarize chunk {i}");
        let request = ModelRequest {
            request_id: format!("req-{i}"),
            identity: identity.clone(),
            prompt: prompt.clone(),
            data_use: DataUse::LocalOnly,
            max_output_tokens: 128,
        };
        let estimate = BudgetVector {
            money_micro_usd: 10_000,
            tokens: 10_000,
            ..BudgetVector::default()
        };
        let routed = route(
            &registry,
            &mut ledger,
            "acct-root",
            &request,
            estimate,
            &format!("idem-{i}"),
        )
        .map_err(|e| format!("{e:?}"))?;

        live_outputs.push(routed.response.output.clone());
        let cost = if no_cost { None } else { Some(routed.cost_micro_usd) };
        oracle.record(OracleRecord::from_response(
            &format!("step-{i}"),
            "ep-1",
            &prompt,
            BTreeMap::new(),
            &routed.response,
            cost,
            3,
            None,
        ));
        prompts.insert(format!("step-{i}"), prompt);
    }

    println!("live_outputs: {live_outputs:?}");
    println!(
        "ledger_committed_live: {}",
        ledger.account("acct-root").unwrap().committed.money_micro_usd
    );
    println!("oracle_episode_cost: {}", oracle.episode_cost("ep-1"));

    // Replay: no model is called, the recorded outputs come back.
    let before = ledger.account("acct-root").unwrap().committed.money_micro_usd;
    match oracle.replay_episode("ep-1", &prompts) {
        Ok(replayed) => {
            let outputs: Vec<String> = replayed.iter().map(|r| r.output.clone()).collect();
            println!("replay_outputs: {outputs:?}");
            println!("replay_matches_live: {}", outputs == live_outputs);
            println!("replay_model_calls: {}", oracle.model_calls);
            println!(
                "ledger_unchanged_by_replay: {}",
                ledger.account("acct-root").unwrap().committed.money_micro_usd == before
            );
        }
        Err(e) => {
            println!("replay_refused: {e:?}");
            println!("replay_matches_live: false");
        }
    }

    // A harness fault is our bug, not the model's.
    let mut faults = Oracle::new();
    let response = ModelResponse {
        request_id: "req-h".to_string(),
        identity: identity.clone(),
        output: String::new(),
        input_tokens: 0,
        output_tokens: 0,
        finish_reason: "error".to_string(),
    };
    faults.record(OracleRecord::from_response(
        "step-h",
        "ep-1",
        "prompt",
        BTreeMap::new(),
        &response,
        Some(0),
        1,
        Some((StepFault::Harness, "missing tool schema".to_string())),
    ));
    println!("harness_faults: {}", faults.harness_faults().len());

    Ok(())
}
