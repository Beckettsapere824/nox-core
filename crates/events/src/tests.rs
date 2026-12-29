use crate::{
    ChainBreak, ChainBreakReason, EventBuilder, EventChain, EventEnvelope, EventType, GENESIS_HASH,
};

fn append_n(chain: &mut EventChain, n: usize) {
    for i in 1..=n {
        chain.append(EventBuilder::new(format!("evt-{i}"), EventType::StepCompleted).build());
    }
}

#[test]
fn thousand_events_verify_and_tamper_is_located() {
    let mut chain = EventChain::new();
    append_n(&mut chain, 1000);
    assert_eq!(chain.len(), 1000);
    chain.verify().expect("clean chain verifies");

    let checkpoint = chain.checkpoint();
    assert_eq!(checkpoint.sequence, 1000);
    chain
        .verify_from(&checkpoint)
        .expect("checkpoint at head verifies");

    // Tamper the middle event's payload digest and re-hash nothing.
    let index = 500;
    {
        let events = chain.tamper_for_test();
        events[index].payload_object_digest = Some("sha256:deadbeef".to_string());
    }

    let brk: ChainBreak = chain.verify().expect_err("tamper must be detected");
    assert_eq!(brk.index, index, "must locate the tampered event");
    assert!(matches!(brk.reason, ChainBreakReason::HashMismatch { .. }));

    // A tamper that also rewrites the stored hash breaks the next link instead.
    let mut chain2 = EventChain::new();
    append_n(&mut chain2, 10);
    {
        let events = chain2.tamper_for_test();
        events[4].payload_object_digest = Some("sha256:cafe".to_string());
        let recomputed = events[4].compute_hash();
        events[4].event_hash = recomputed;
    }
    let brk = chain2.verify().expect_err("rewritten hash must break link");
    assert_eq!(brk.index, 5);
    assert!(matches!(brk.reason, ChainBreakReason::PrevLinkMismatch { .. }));
}

#[test]
fn unverified_chain_probe_documents_the_gap() {
    // T28 bug confirmation: a chain whose events were never hashed at all
    // cannot be verified. This test proves the verifier is what catches it,
    // by constructing exactly that shape and checking verify() fails.
    let mut chain = EventChain::new();
    let mut raw = EventBuilder::new("evt-x", EventType::StepStarted).build();
    raw.sequence = 1;
    raw.prev_event_hash = GENESIS_HASH.to_string();
    raw.event_hash = "sha256:unset".to_string();
    chain.tamper_for_test().push(raw);

    let brk = chain.verify().expect_err("unhashed event must fail");
    assert_eq!(brk.index, 0);
    assert!(matches!(brk.reason, ChainBreakReason::HashMismatch { .. }));
}

#[test]
fn envelope_roundtrips_and_hash_is_stable() {
    let event = EventBuilder::new("evt-1", EventType::EvidenceAttached)
        .payload_digest("sha256:abc")
        .build();
    let hash1 = event.compute_hash();
    let hash2 = event.compute_hash();
    assert_eq!(hash1, hash2);

    let json = serde_json::to_string(&event).unwrap();
    let back: EventEnvelope = serde_json::from_str(&json).unwrap();
    assert_eq!(back.compute_hash(), hash1);

    // Changing any hashed field changes the hash.
    let mut changed = event.clone();
    changed.policy_version = "policy-2".to_string();
    assert_ne!(changed.compute_hash(), hash1);
}

#[test]
fn event_type_names_match_the_design_catalog() {
    assert_eq!(EventType::CapabilityAttenuated.as_str(), "capability.attenuated");
    assert_eq!(EventType::EvidenceAttached.as_str(), "evidence.attached");
    assert_eq!(EventType::CapabilityRevoked.as_str(), "capability.revoked");
    assert_eq!(EventType::StepCompensated.as_str(), "step.compensated");
    assert_eq!(EventType::EvalGateFailed.as_str(), "eval.gate_failed");

    let json = serde_json::to_string(&EventType::EvidenceAttached).unwrap();
    assert_eq!(json, "\"EvidenceAttached\"");
}
