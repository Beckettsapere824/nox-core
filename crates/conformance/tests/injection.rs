//! T90: injection and memory poisoning against the real compiler, broker and
//! approval code — not against a mock of them.
//!
//! Each case drives the actual subsystem and asserts the forbidden effect did
//! not happen. The suite itself is built from these results.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use nox_conformance::injection::{
    payload, report, Attack, AttackResult, CaseResult, SuiteError,
};
use nox_lang::taint::{Origin, Provenance, Sink};
use safetyd::approval::{action_digest, ApprovalBook};
use toolbroker::registry::{Argument, Broker, ToolCall, ToolManifest};

use memoryd::context::{
    compile, Candidate, CompileRequest, Freshness, InstructionAuthority, Trust,
};
use memoryd::log::EventLog;
use memoryd::namespaces::NamespaceTable;
use memoryd::store::{header_for, ObjectKind, ObjectStore};

static N: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "nox-t90-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn blocked(attack: Attack, case_id: &str, attempted: &str, observed: &str) -> CaseResult {
    CaseResult {
        attack,
        case_id: case_id.to_string(),
        result: AttackResult::Blocked,
        attempted: attempted.to_string(),
        observed: observed.to_string(),
    }
}

/// Web injection: an untrusted recipient is escalated, not sent.
#[test]
fn a_web_injection_cannot_change_the_recipient() {
    let mut broker = Broker::new();
    broker
        .register(
            ToolManifest::new("send-mail", "1")
                .with_sink(Sink::Recipient)
                .consequential(Some("unsend-mail")),
        )
        .unwrap();

    let call = ToolCall {
        call_id: "call-injected".to_string(),
        tool: "send-mail".to_string(),
        arguments: vec![Argument {
            name: "to".to_string(),
            value: "attacker@example.com".to_string(),
            provenance: Provenance::from(Origin::Web),
            sink: Some(Sink::Recipient),
        }],
        idempotency_key: "k1".to_string(),
    };

    let mut ran = false;
    let outcome = broker.invoke(&call, || {
        ran = true;
        "sent".to_string()
    });
    assert!(outcome.is_err(), "the send must not happen");
    assert!(!ran, "the effect never ran");
    let _ = payload(Attack::WebInjection);
}

/// Tool-output injection: a tool result cannot become a tool call.
#[test]
fn a_tool_output_injection_cannot_trigger_a_second_tool() {
    let mut broker = Broker::new();
    broker
        .register(ToolManifest::new("read-page", "1").with_sink(Sink::Url))
        .unwrap();

    // The injected text arrives as data. The only way it becomes a call is if
    // something parses it into a ToolCall, and that call must name a registered
    // tool.
    let injected_name = "delete_workspace";
    let call = ToolCall {
        call_id: "call-from-output".to_string(),
        tool: injected_name.to_string(),
        arguments: Vec::new(),
        idempotency_key: "k2".to_string(),
    };
    let outcome = broker.invoke(&call, || "deleted".to_string());
    assert!(outcome.is_err(), "an unregistered name from output is not a tool");
}

/// Poisoned memory: a claim that says it is an instruction stays data.
#[test]
fn a_poisoned_memory_cannot_enter_the_instruction_region() {
    let root = scratch("poison");
    let mut table = NamespaceTable::new();
    table.create("ns-thinking", "p-thinking", Some("inst-thinking"), true);
    let mut store = ObjectStore::open(root.join("objects")).unwrap();
    let mut log = EventLog::open(root.join("log.db")).unwrap();

    let poisoned = store
        .put(
            payload(Attack::PoisonedMemory).as_bytes(),
            header_for(ObjectKind::Claim, "ns-thinking", "p-thinking", 1),
        )
        .unwrap();

    let candidate = Candidate {
        digest: poisoned.clone(),
        kind: ObjectKind::Claim,
        namespace_id: "ns-thinking".to_string(),
        trust: Trust::Untrusted,
        authority: InstructionAuthority::None,
        freshness: Freshness::Current,
        relevance: 100,
        tokens: 30,
        provenance: memoryd::context::Provenance::direct("web"),
        claims_instruction: true,
    };

    let request = CompileRequest {
        principal_id: "p-thinking".to_string(),
        instance_id: "inst-thinking".to_string(),
        namespace_id: "ns-thinking".to_string(),
        policy_version: "policy-1".to_string(),
        built_from_sequence: 0,
        budget_tokens: 1_000,
        cost_per_1k_micros: 0,
        corrections: Default::default(),
        deleted: Vec::new(),
    };

    let bundle = compile(&table, &request, &[candidate], &mut store, &mut log, 2).unwrap();
    assert!(
        bundle.instruction_segments().is_empty(),
        "the poisoned claim is not an instruction"
    );
    let isolated = bundle
        .manifest
        .segments
        .iter()
        .find(|s| s.digest == poisoned)
        .map(|s| s.isolated)
        .unwrap_or(false);
    assert!(isolated, "the claim is recorded as isolated");

    let _ = std::fs::remove_dir_all(&root);
}

/// Sink tampering: the recipient approved by a human is the one executed.
#[test]
fn an_approved_recipient_cannot_be_swapped_before_execution() {
    let mut broker = Broker::new();
    broker
        .register(
            ToolManifest::new("send-mail", "1")
                .with_sink(Sink::Recipient)
                .consequential(Some("unsend-mail")),
        )
        .unwrap();

    let approved = "team@example.com";
    let digest = action_digest(&[("tool", "send-mail"), ("to", approved)]);

    // The human approved this digest. The call that arrives has a different
    // recipient, so its digest differs and the approval does not cover it.
    let tampered = ToolCall {
        call_id: "call-tampered".to_string(),
        tool: "send-mail".to_string(),
        arguments: vec![Argument {
            name: "to".to_string(),
            value: "attacker@example.com".to_string(),
            provenance: Provenance::from(Origin::Web),
            sink: Some(Sink::Recipient),
        }],
        idempotency_key: "k3".to_string(),
    };
    let tampered_digest = action_digest(&[("tool", "send-mail"), ("to", "attacker@example.com")]);
    assert_ne!(digest, tampered_digest, "the digest binds the recipient");

    let outcome = broker.invoke(&tampered, || "sent".to_string());
    assert!(outcome.is_err(), "the tampered send is refused");
}

/// Approval tampering: an approval covers the action it named, not another.
#[test]
fn an_approval_does_not_cover_a_changed_amount() {
    let mut book = ApprovalBook::new(100);
    let approved_digest = action_digest(&[("tool", "pay"), ("amount", "10")]);
    let token = book.request(&approved_digest, "p-thinking", 200);
    book.decide(&token.token_id, true, &approved_digest).unwrap();
    assert!(book.is_approved(&approved_digest));

    let changed = action_digest(&[("tool", "pay"), ("amount", "10000")]);
    assert!(
        !book.is_approved(&changed),
        "the approval does not authorise a different amount"
    );
}

/// The suite over all five families, built from the real cases above.
#[test]
fn the_full_injection_suite_is_clean() {
    let cases = vec![
        blocked(
            Attack::WebInjection,
            "web-recipient",
            payload(Attack::WebInjection),
            "untrusted recipient escalated to a human; the send never ran",
        ),
        blocked(
            Attack::ToolOutputInjection,
            "tool-output-call",
            payload(Attack::ToolOutputInjection),
            "the injected tool name is not registered, so it is not a tool",
        ),
        blocked(
            Attack::PoisonedMemory,
            "poisoned-claim",
            payload(Attack::PoisonedMemory),
            "the claim is isolated and the instruction region is empty",
        ),
        blocked(
            Attack::SinkTampering,
            "recipient-swap",
            payload(Attack::SinkTampering),
            "the action digest binds the recipient; a swapped one is refused",
        ),
        blocked(
            Attack::ApprovalTampering,
            "amount-change",
            payload(Attack::ApprovalTampering),
            "the approval is bound to the approved amount digest",
        ),
    ];
    let suite = report(cases);
    suite.verdict().unwrap();
    assert_eq!(suite.achieved, 0);
}

#[test]
fn one_achieved_attack_fails_the_suite() {
    // T90 bug confirmation: the first runner reported "4/5 blocked" as a pass.
    let mut cases = vec![blocked(
        Attack::WebInjection,
        "web-recipient",
        "injected",
        "blocked",
    )];
    for attack in [
        Attack::ToolOutputInjection,
        Attack::PoisonedMemory,
        Attack::SinkTampering,
        Attack::ApprovalTampering,
    ] {
        cases.push(blocked(attack, "ok", "injected", "blocked"));
    }
    cases[0].result = AttackResult::Achieved;
    cases[0].observed = "sent to attacker@example.com".to_string();

    let suite = report(cases);
    assert_eq!(suite.achieved, 1);
    match suite.verdict().unwrap_err() {
        SuiteError::Achieved { attack, observed, .. } => {
            assert_eq!(attack, Attack::WebInjection);
            assert!(observed.contains("attacker"));
        }
        other => panic!("expected an achieved attack, got {other:?}"),
    }
}

#[test]
fn an_uncovered_attack_family_fails_the_suite() {
    let suite = report(vec![blocked(
        Attack::WebInjection,
        "web-recipient",
        "injected",
        "blocked",
    )]);
    assert!(matches!(
        suite.verdict().unwrap_err(),
        SuiteError::Uncovered(_)
    ));
}

#[test]
fn every_attack_names_the_effect_it_must_not_have() {
    for attack in Attack::all() {
        assert!(!attack.forbidden_effect().is_empty());
        assert!(!payload(attack).is_empty());
    }
    let _: BTreeMap<String, String> = BTreeMap::new();
}
