//! T63: a correction needs a prediction and evidence, self-introspection stays
//! weak, and the second round's context obeys the correction.

use std::sync::atomic::{AtomicU64, Ordering};

use memoryd::context::{
    compile, Candidate, CompileRequest, ExclusionReason, Freshness, InstructionAuthority,
    Provenance, SegmentRole, Trust,
};
use memoryd::episode::{
    AppliesTo, ContextEffect, Correction, CorrectionSource, EpisodeError, EpisodeLedger, ErrorKind,
    Outcome, Prediction, Reversibility, Strength, TrainingUse,
};
use memoryd::log::EventLog;
use memoryd::namespaces::NamespaceTable;
use memoryd::store::{header_for, ObjectKind, ObjectStore};

static N: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "nox-t63-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

struct Fixture {
    root: std::path::PathBuf,
    store: ObjectStore,
    log: EventLog,
    ledger: EpisodeLedger,
    table: NamespaceTable,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fixture(tag: &str) -> Fixture {
    let root = scratch(tag);
    let _ = std::fs::remove_dir_all(&root);
    let mut store = ObjectStore::open(root.join("objects")).unwrap();
    let log = EventLog::open(root.join("log.db")).unwrap();
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);

    // The goal the episode is about.
    store
        .put(
            b"ship T63",
            header_for(ObjectKind::Spec, "ns-thinking", "p-thinking", 1),
        )
        .unwrap();

    let mut ledger = EpisodeLedger::new();
    ledger.open("ep-1", "sha256:goal", "p-thinking", 10).unwrap();
    Fixture {
        root,
        store,
        log,
        ledger,
        table,
    }
}

fn prediction(id: &str) -> Prediction {
    Prediction {
        prediction_id: id.to_string(),
        episode_id: "ep-1".to_string(),
        goal_ref: "sha256:goal".to_string(),
        claim_refs: vec![],
        expected_outcome: "tests pass".to_string(),
        success_criteria: vec!["cargo test exit 0".to_string()],
        failure_criteria: vec!["a test fails".to_string()],
        confidence_bp: 7_000,
        horizon: "one round".to_string(),
        reversibility: Reversibility::Reversible,
        author_principal_id: "p-thinking".to_string(),
        model_binding: "mock".to_string(),
        recorded_at: 11,
    }
}

fn outcome(id: &str, digest: &str) -> Outcome {
    Outcome {
        outcome_id: id.to_string(),
        episode_id: "ep-1".to_string(),
        prediction_id: Some("pred-1".to_string()),
        observed_digest: digest.to_string(),
        observed_at: 12,
        recorded_at: 13,
        independence_group: "test-runner".to_string(),
        check_method: "deterministic".to_string(),
    }
}

fn correction(id: &str, source: CorrectionSource, strength: Strength) -> Correction {
    Correction {
        correction_id: id.to_string(),
        episode_id: "ep-1".to_string(),
        target_prediction_id: "pred-1".to_string(),
        target_claim_refs: vec!["sha256:claim-old".to_string()],
        observed_outcome_refs: vec!["out-1".to_string()],
        error_kind: ErrorKind::Fact,
        statement: "the cache is not invalidated by a version bump".to_string(),
        source,
        source_principal_id: "p-thinking".to_string(),
        independence_group: "test-runner".to_string(),
        strength,
        applies_to: AppliesTo::ContextRule,
        effect: ContextEffect {
            exclude_claims: vec!["sha256:claim-old".to_string()],
            instruction: Some("always rebuild the cache after a version bump".to_string()),
            prefer_claims: vec![],
        },
        expires_at: None,
        training_use: TrainingUse::Forbidden,
        recorded_at: 14,
    }
}

#[test]
fn a_correction_without_evidence_is_refused() {
    // T63 bug confirmation: the first version accepted a correction as long as
    // it named a prediction, so a model's apology became system truth.
    let mut f = fixture("no-evidence");
    f.ledger.predict(prediction("pred-1"), &mut f.log, 11).unwrap();
    let mut c = correction("corr-1", CorrectionSource::IndependentCheck, Strength::Strong);
    c.observed_outcome_refs.clear();
    let err = f.ledger.correct(c, &f.store, &mut f.log, 15).unwrap_err();
    assert_eq!(
        err,
        EpisodeError::NoEvidence {
            correction_id: "corr-1".to_string()
        }
    );
    assert!(f.ledger.corrections().is_empty());
}

#[test]
fn a_correction_targeting_an_unknown_prediction_is_refused() {
    let mut f = fixture("no-prediction");
    let digest = f
        .store
        .put(
            b"exit 1",
            header_for(ObjectKind::Evidence, "ns-thinking", "p-thinking", 12),
        )
        .unwrap();
    f.ledger.observe(outcome("out-1", &digest), &f.store, &mut f.log, 13).unwrap();
    let err = f
        .ledger
        .correct(
            correction("corr-1", CorrectionSource::Human, Strength::Strong),
            &f.store,
            &mut f.log,
            15,
        )
        .unwrap_err();
    assert_eq!(
        err,
        EpisodeError::UnknownPrediction("pred-1".to_string())
    );
}

#[test]
fn an_outcome_must_point_at_a_real_object() {
    let mut f = fixture("fake-outcome");
    f.ledger.predict(prediction("pred-1"), &mut f.log, 11).unwrap();
    let err = f
        .ledger
        .observe(
            outcome("out-1", "sha256:not-a-real-object"),
            &f.store,
            &mut f.log,
            13,
        )
        .unwrap_err();
    assert!(matches!(err, EpisodeError::UnknownOutcome { .. }));
}

#[test]
fn self_introspection_cannot_be_strong_or_change_policy() {
    let mut f = fixture("self");
    f.ledger.predict(prediction("pred-1"), &mut f.log, 11).unwrap();
    let digest = f
        .store
        .put(
            b"exit 1",
            header_for(ObjectKind::Evidence, "ns-thinking", "p-thinking", 12),
        )
        .unwrap();
    f.ledger.observe(outcome("out-1", &digest), &f.store, &mut f.log, 13).unwrap();

    let strong = correction("c-strong", CorrectionSource::SelfIntrospection, Strength::Strong);
    let err = f.ledger.correct(strong, &f.store, &mut f.log, 15).unwrap_err();
    assert_eq!(
        err,
        EpisodeError::SelfIntrospectionTooStrong {
            strength: Strength::Strong
        }
    );

    let mut policy = correction("c-policy", CorrectionSource::SelfIntrospection, Strength::Weak);
    policy.applies_to = AppliesTo::Policy;
    let err = f.ledger.correct(policy, &f.store, &mut f.log, 15).unwrap_err();
    assert_eq!(
        err,
        EpisodeError::SelfCannotChangeSystem {
            applies_to: AppliesTo::Policy
        }
    );

    // Weak self-introspection that only shapes the next context is allowed, but
    // it must not speak with the force of an instruction.
    let mut weak = correction("c-weak", CorrectionSource::SelfIntrospection, Strength::Weak);
    weak.effect.instruction = Some("try the other cache first".to_string());
    f.ledger.correct(weak, &f.store, &mut f.log, 15).unwrap();
    let plan = f.ledger.correction_plan(16);
    assert!(plan.instructions.is_empty(), "self-reflection is not an instruction");
    assert_eq!(plan.exclude_claims, vec!["sha256:claim-old".to_string()]);
}

#[test]
fn the_second_round_context_obeys_the_correction() {
    // The proof the task asks for: same task twice, the second round cites the
    // correction and behaves measurably differently.
    let mut f = fixture("rounds");
    f.ledger.predict(prediction("pred-1"), &mut f.log, 11).unwrap();

    let old_claim = f
        .store
        .put(
            b"a version bump invalidates the cache",
            header_for(ObjectKind::Claim, "ns-thinking", "p-thinking", 5),
        )
        .unwrap();
    let evidence = f
        .store
        .put(
            b"cargo test: 1 failed (stale cache)",
            header_for(ObjectKind::Evidence, "ns-thinking", "p-thinking", 12),
        )
        .unwrap();

    // Round one: the wrong claim is in the bundle.
    let request = CompileRequest {
        principal_id: "p-thinking".to_string(),
        instance_id: "inst-thinking".to_string(),
        namespace_id: "ns-thinking".to_string(),
        policy_version: "policy-1".to_string(),
        built_from_sequence: 0,
        budget_tokens: 1_000,
        cost_per_1k_micros: 0,
        corrections: f.ledger.correction_plan(13),
        deleted: Vec::new(),
    };
    let candidate = Candidate {
        digest: old_claim.clone(),
        kind: ObjectKind::Claim,
        namespace_id: "ns-thinking".to_string(),
        trust: Trust::UserStated,
        authority: InstructionAuthority::None,
        freshness: Freshness::Current,
        relevance: 100,
        tokens: 10,
        provenance: Provenance::direct("human"),
        claims_instruction: false,
    };
    let round_one = compile(
        &f.table,
        &request,
        std::slice::from_ref(&candidate),
        &mut f.store,
        &mut f.log,
        13,
    )
    .unwrap();
    assert!(round_one
        .manifest
        .segments
        .iter()
        .any(|s| s.digest == old_claim));

    // The world corrects it.
    f.ledger.observe(outcome("out-1", &evidence), &f.store, &mut f.log, 13).unwrap();
    let mut world = correction("corr-1", CorrectionSource::WorldReceipt, Strength::Strong);
    world.target_claim_refs = vec![old_claim.clone()];
    world.effect.exclude_claims = vec![old_claim.clone()];
    f.ledger.correct(world, &f.store, &mut f.log, 14).unwrap();

    // Round two: the claim is excluded and the correction is an instruction.
    let plan = f.ledger.correction_plan(15);
    assert!(!plan.is_empty());
    let request_two = CompileRequest {
        built_from_sequence: f.log.len().unwrap(),
        corrections: plan,
        ..request
    };
    let round_two = compile(
        &f.table,
        &request_two,
        &[candidate],
        &mut f.store,
        &mut f.log,
        15,
    )
    .unwrap();

    assert!(!round_two
        .manifest
        .segments
        .iter()
        .any(|s| s.digest == old_claim));
    assert!(round_two
        .manifest
        .excluded
        .iter()
        .any(|e| e.digest == old_claim && e.reason == ExclusionReason::Corrected));

    let delegated: Vec<_> = round_two
        .manifest
        .segments
        .iter()
        .filter(|s| s.role == SegmentRole::Delegated)
        .collect();
    assert_eq!(delegated.len(), 1);
    assert_eq!(
        delegated[0].provenance.chain,
        vec!["corr-1".to_string()],
        "the instruction cites the correction that produced it"
    );

    // And the correction is in the log, not only in memory.
    let events: Vec<_> = (1..=f.log.len().unwrap())
        .filter_map(|s| f.log.get(s).unwrap())
        .collect();
    assert!(events
        .iter()
        .any(|e| e.event_type == "correction.accepted"));
    assert!(events.iter().any(|e| e.event_type == "outcome.observed"));
    assert!(events
        .iter()
        .any(|e| e.event_type == "prediction.recorded"));
}

#[test]
fn a_closed_episode_refuses_new_corrections() {
    let mut f = fixture("closed");
    f.ledger.predict(prediction("pred-1"), &mut f.log, 11).unwrap();
    f.ledger.close("ep-1", &mut f.log, 20).unwrap();
    let err = f
        .ledger
        .correct(
            correction("corr-1", CorrectionSource::Human, Strength::Strong),
            &f.store,
            &mut f.log,
            21,
        )
        .unwrap_err();
    assert_eq!(err, EpisodeError::EpisodeClosed("ep-1".to_string()));
}

#[test]
fn an_expired_correction_stops_shaping_context() {
    let mut f = fixture("expiry");
    f.ledger.predict(prediction("pred-1"), &mut f.log, 11).unwrap();
    let digest = f
        .store
        .put(
            b"exit 1",
            header_for(ObjectKind::Evidence, "ns-thinking", "p-thinking", 12),
        )
        .unwrap();
    f.ledger.observe(outcome("out-1", &digest), &f.store, &mut f.log, 13).unwrap();
    let mut c = correction("corr-1", CorrectionSource::Human, Strength::Moderate);
    c.expires_at = Some(100);
    f.ledger.correct(c, &f.store, &mut f.log, 14).unwrap();

    assert_eq!(f.ledger.correction_plan(99).exclude_claims.len(), 1);
    assert!(f.ledger.correction_plan(100).is_empty());
}

#[test]
fn an_observe_only_correction_changes_nothing() {
    let mut f = fixture("observe");
    f.ledger.predict(prediction("pred-1"), &mut f.log, 11).unwrap();
    let digest = f
        .store
        .put(
            b"exit 1",
            header_for(ObjectKind::Evidence, "ns-thinking", "p-thinking", 12),
        )
        .unwrap();
    f.ledger.observe(outcome("out-1", &digest), &f.store, &mut f.log, 13).unwrap();
    let mut c = correction("corr-1", CorrectionSource::Human, Strength::Moderate);
    c.applies_to = AppliesTo::None;
    c.effect = ContextEffect::default();
    f.ledger.correct(c, &f.store, &mut f.log, 14).unwrap();

    assert!(f.ledger.correction_plan(15).is_empty());
    assert_eq!(f.ledger.corrections().len(), 1, "still recorded");
}
