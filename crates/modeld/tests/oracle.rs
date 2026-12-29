//! T68: a record without cost cannot be replayed, a changed input is refused,
//! and replay calls no model.

use std::collections::BTreeMap;

use modeld::oracle::{digest_of, Oracle, OracleRecord, ReplayError, StepFault};
use modeld::registry::{ModelIdentity, ModelResponse};

fn local() -> ModelIdentity {
    ModelIdentity::new("local", "small", "1")
}

fn response(output: &str) -> ModelResponse {
    ModelResponse {
        request_id: "req-1".to_string(),
        identity: local(),
        output: output.to_string(),
        input_tokens: 10,
        output_tokens: 5,
        finish_reason: "stop".to_string(),
    }
}

#[test]
fn a_record_without_cost_is_incomplete_and_cannot_be_replayed() {
    // T68 bug confirmation: a record missing cost was replayed as if the call
    // were free, so budget checks in replay passed that would fail live.
    let mut oracle = Oracle::new();
    let mut record = OracleRecord::from_response(
        "step-1",
        "ep-1",
        "the prompt",
        BTreeMap::new(),
        &response("answer"),
        None,
        42,
        None,
    );
    assert_eq!(record.validate(), vec!["cost_micro_usd"]);
    oracle.record(record.clone());

    let err = oracle.replay("step-1", "the prompt").unwrap_err();
    assert!(matches!(err, ReplayError::Incomplete { .. }));

    record.cost_micro_usd = Some(7);
    oracle.record(record);
    let replayed = oracle.replay("step-1", "the prompt").unwrap();
    assert_eq!(replayed.output, "answer");
    assert_eq!(oracle.model_calls, 0, "replay made no model call");
}

#[test]
fn a_fault_without_a_detail_is_incomplete() {
    let mut oracle = Oracle::new();
    let record = OracleRecord {
        step_id: "step-1".to_string(),
        episode_id: "ep-1".to_string(),
        input_digest: digest_of(b"prompt"),
        identity: local(),
        parameters: BTreeMap::new(),
        output: String::new(),
        input_tokens: 0,
        output_tokens: 0,
        cost_micro_usd: Some(1),
        latency_ms: 1,
        fault: Some(StepFault::Model),
        fault_detail: None,
    };
    assert_eq!(record.validate(), vec!["fault_detail"]);
    oracle.record(record);
    assert!(matches!(
        oracle.replay("step-1", "prompt").unwrap_err(),
        ReplayError::Incomplete { .. }
    ));
}

#[test]
fn replay_refuses_a_changed_input() {
    let mut oracle = Oracle::new();
    oracle.record(OracleRecord::from_response(
        "step-1",
        "ep-1",
        "original prompt",
        BTreeMap::new(),
        &response("answer"),
        Some(1),
        1,
        None,
    ));
    let err = oracle.replay("step-1", "different prompt").unwrap_err();
    match err {
        ReplayError::InputChanged {
            recorded, provided, ..
        } => {
            assert_eq!(recorded, digest_of(b"original prompt"));
            assert_ne!(provided, recorded);
        }
        other => panic!("expected an input change, got {other:?}"),
    }
}

#[test]
fn an_unknown_step_is_reported() {
    let mut oracle = Oracle::new();
    assert_eq!(
        oracle.replay("nope", "prompt").unwrap_err(),
        ReplayError::UnknownStep("nope".to_string())
    );
}

#[test]
fn a_harness_fault_is_not_counted_as_a_model_fault() {
    let mut oracle = Oracle::new();
    oracle.record(OracleRecord::from_response(
        "step-harness",
        "ep-1",
        "prompt",
        BTreeMap::new(),
        &response(""),
        Some(0),
        1,
        Some((StepFault::Harness, "missing tool schema".to_string())),
    ));
    oracle.record(OracleRecord::from_response(
        "step-model",
        "ep-1",
        "prompt",
        BTreeMap::new(),
        &response(""),
        Some(0),
        1,
        Some((StepFault::Model, "wrong answer".to_string())),
    ));

    let harness: Vec<_> = oracle
        .harness_faults()
        .iter()
        .map(|r| r.step_id.clone())
        .collect();
    assert_eq!(harness, vec!["step-harness".to_string()]);
}

#[test]
fn an_episode_replays_in_step_order_and_costs_nothing_new() {
    let mut oracle = Oracle::new();
    let mut prompts = BTreeMap::new();
    for i in 0..3 {
        let prompt = format!("prompt {i}");
        oracle.record(OracleRecord::from_response(
            &format!("step-{i}"),
            "ep-1",
            &prompt,
            BTreeMap::new(),
            &response(&format!("answer {i}")),
            Some(10),
            1,
            None,
        ));
        prompts.insert(format!("step-{i}"), prompt);
    }

    let replayed = oracle.replay_episode("ep-1", &prompts).unwrap();
    assert_eq!(replayed.len(), 3);
    assert_eq!(replayed[0].output, "answer 0");
    assert_eq!(replayed[2].output, "answer 2");
    assert_eq!(oracle.episode_cost("ep-1"), 30);
    assert_eq!(oracle.model_calls, 0);
}

#[test]
fn an_episode_replay_without_a_prompt_is_refused() {
    let mut oracle = Oracle::new();
    oracle.record(OracleRecord::from_response(
        "step-1",
        "ep-1",
        "prompt",
        BTreeMap::new(),
        &response("answer"),
        Some(1),
        1,
        None,
    ));
    assert_eq!(
        oracle.replay_episode("ep-1", &BTreeMap::new()).unwrap_err(),
        ReplayError::UnknownStep("step-1".to_string())
    );
}
