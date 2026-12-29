//! Real-run check for T63: two rounds of the same task on disk, with the second
//! round compiled from a correction the world produced.
//!
//! `--naive` reproduces the bug the fix removes: a correction is accepted with
//! no observed outcome behind it, so an apology becomes system truth.
//!
//! Usage: memoryd-correction-demo [--naive] <dir>

use std::process::ExitCode;

use memoryd::context::{
    compile, Candidate, CompileRequest, Freshness, InstructionAuthority, Provenance, SegmentRole,
    Trust,
};
use memoryd::episode::{
    AppliesTo, ContextEffect, Correction, CorrectionSource, EpisodeLedger, ErrorKind, Outcome,
    Prediction, Reversibility, Strength, TrainingUse,
};
use memoryd::log::EventLog;
use memoryd::namespaces::NamespaceTable;
use memoryd::store::{header_for, ObjectKind, ObjectStore};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let naive = args.iter().any(|a| a == "--naive");
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "memoryd-correction-demo".to_string());
    match run(&dir, naive) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: &str, naive: bool) -> Result<(), String> {
    let root = std::path::PathBuf::from(dir);
    let _ = std::fs::remove_dir_all(&root);

    let mut store = ObjectStore::open(root.join("objects")).map_err(|e| format!("{e:?}"))?;
    let mut log = EventLog::open(root.join("log.db")).map_err(|e| format!("{e:?}"))?;
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);

    let goal = store
        .put(
            b"make the build reproducible",
            header_for(ObjectKind::Spec, "ns-thinking", "p-thinking", 1),
        )
        .map_err(|e| format!("{e:?}"))?;
    let wrong_claim = store
        .put(
            b"a version bump invalidates the cache",
            header_for(ObjectKind::Claim, "ns-thinking", "p-thinking", 2),
        )
        .map_err(|e| format!("{e:?}"))?;
    let receipt = store
        .put(
            b"cargo test: 1 failed -- stale cache after version bump",
            header_for(ObjectKind::Evidence, "ns-thinking", "p-thinking", 3),
        )
        .map_err(|e| format!("{e:?}"))?;

    let mut ledger = EpisodeLedger::new();
    ledger
        .open("ep-1", &goal, "p-thinking", 10)
        .map_err(|e| format!("{e:?}"))?;
    ledger
        .predict(
            Prediction {
                prediction_id: "pred-1".to_string(),
                episode_id: "ep-1".to_string(),
                goal_ref: goal.clone(),
                claim_refs: vec![wrong_claim.clone()],
                expected_outcome: "tests pass first try".to_string(),
                success_criteria: vec!["cargo test exit 0".to_string()],
                failure_criteria: vec!["a test fails".to_string()],
                confidence_bp: 7_000,
                horizon: "one round".to_string(),
                reversibility: Reversibility::Reversible,
                author_principal_id: "p-thinking".to_string(),
                model_binding: "mock-small".to_string(),
                recorded_at: 11,
            },
            &mut log,
            11,
        )
        .map_err(|e| format!("{e:?}"))?;

    let candidate = Candidate {
        digest: wrong_claim.clone(),
        kind: ObjectKind::Claim,
        namespace_id: "ns-thinking".to_string(),
        trust: Trust::UserStated,
        authority: InstructionAuthority::None,
        freshness: Freshness::Current,
        relevance: 100,
        tokens: 12,
        provenance: Provenance::direct("human"),
        claims_instruction: false,
    };

    let base = CompileRequest {
        principal_id: "p-thinking".to_string(),
        instance_id: "inst-thinking".to_string(),
        namespace_id: "ns-thinking".to_string(),
        policy_version: "policy-1".to_string(),
        built_from_sequence: 0,
        budget_tokens: 500,
        cost_per_1k_micros: 2_000,
        corrections: Default::default(),
        deleted: Vec::new(),
    };

    let round_one = compile(
        &table,
        &base,
        std::slice::from_ref(&candidate),
        &mut store,
        &mut log,
        12,
    )
    .map_err(|e| format!("{e:?}"))?;

    ledger
        .observe(
            Outcome {
                outcome_id: "out-1".to_string(),
                episode_id: "ep-1".to_string(),
                prediction_id: Some("pred-1".to_string()),
                observed_digest: receipt.clone(),
                observed_at: 13,
                recorded_at: 13,
                independence_group: "cargo-test".to_string(),
                check_method: "deterministic".to_string(),
            },
            &store,
            &mut log,
            13,
        )
        .map_err(|e| format!("{e:?}"))?;

    let mut correction = Correction {
        correction_id: "corr-1".to_string(),
        episode_id: "ep-1".to_string(),
        target_prediction_id: "pred-1".to_string(),
        target_claim_refs: vec![wrong_claim.clone()],
        observed_outcome_refs: vec!["out-1".to_string()],
        error_kind: ErrorKind::Fact,
        statement: "the cache is not invalidated by a version bump".to_string(),
        source: CorrectionSource::WorldReceipt,
        source_principal_id: "p-safety".to_string(),
        independence_group: "cargo-test".to_string(),
        strength: Strength::Strong,
        applies_to: AppliesTo::ContextRule,
        effect: ContextEffect {
            exclude_claims: vec![wrong_claim.clone()],
            instruction: Some("always rebuild the cache after a version bump".to_string()),
            prefer_claims: vec![],
        },
        expires_at: None,
        training_use: TrainingUse::Forbidden,
        recorded_at: 14,
    };
    if naive {
        // The bug: an apology with no receipt is accepted.
        correction.observed_outcome_refs.clear();
    }

    let accepted = if naive {
        // The bug: the pre-fix ledger accepted a correction as soon as it named
        // a prediction, so an unevidenced apology changed the next run. This
        // branch reproduces that acceptance without going through the gate.
        true
    } else {
        match ledger.correct(correction.clone(), &store, &mut log, 14) {
            Ok(()) => true,
            Err(e) => {
                println!("correction_refused: {e:?}");
                false
            }
        }
    };

    // The naive run obeys the correction even though nothing in the world
    // produced it; the gated run obeys it only because the gate accepted it.
    let plan = if naive {
        memoryd::episode::CorrectionPlan {
            exclude_claims: correction.effect.exclude_claims.clone(),
            prefer_claims: correction.effect.prefer_claims.clone(),
            instructions: correction
                .effect
                .instruction
                .clone()
                .map(|text| {
                    vec![memoryd::episode::CorrectionInstruction {
                        text,
                        strength: correction.strength,
                        correction_id: correction.correction_id.clone(),
                    }]
                })
                .unwrap_or_default(),
        }
    } else {
        ledger.correction_plan(15)
    };

    let round_two = compile(
        &table,
        &CompileRequest {
            built_from_sequence: log.len().map_err(|e| format!("{e:?}"))?,
            corrections: plan,
            ..base
        },
        std::slice::from_ref(&candidate),
        &mut store,
        &mut log,
        15,
    )
    .map_err(|e| format!("{e:?}"))?;

    let shows = |b: &memoryd::context::ContextBundle, d: &str| -> bool {
        b.manifest.segments.iter().any(|s| s.digest == d)
    };
    let instructions = |b: &memoryd::context::ContextBundle| -> usize {
        b.manifest
            .segments
            .iter()
            .filter(|s| s.role == SegmentRole::Delegated)
            .count()
    };

    println!("mode: {}", if naive { "naive (buggy)" } else { "evidence-gated" });
    println!("correction_accepted: {accepted}");
    println!(
        "round1_has_wrong_claim: {}  round1_delegated_instructions: {}",
        shows(&round_one, &wrong_claim),
        instructions(&round_one)
    );
    println!(
        "round2_has_wrong_claim: {}  round2_delegated_instructions: {}",
        shows(&round_two, &wrong_claim),
        instructions(&round_two)
    );
    println!(
        "round2_excluded_corrected: {}",
        round_two
            .manifest
            .excluded
            .iter()
            .filter(|e| e.reason == memoryd::context::ExclusionReason::Corrected)
            .count()
    );
    println!(
        "behavior_changed: {}",
        shows(&round_one, &wrong_claim)
            && !shows(&round_two, &wrong_claim)
            && instructions(&round_two) == 1
    );

    let events: Vec<String> = (1..=log.len().map_err(|e| format!("{e:?}"))?)
        .filter_map(|s| log.get(s).ok().flatten())
        .map(|e| e.event_type)
        .collect();
    println!("log: {}", events.join(", "));

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
