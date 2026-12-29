//! T69: an injected tool name is not a tool, an untrusted recipient is refused,
//! and a retry under one key runs the effect once.

use nox_lang::taint::{Origin, Provenance, Sink};
use toolbroker::registry::{Argument, Broker, ToolCall, ToolError, ToolManifest};

fn send_manifest() -> ToolManifest {
    ToolManifest::new("send-mail", "1")
        .with_capability("net.connect")
        .with_sink(Sink::Recipient)
        .with_sink(Sink::Amount)
        .consequential(Some("unsend-mail"))
}

fn call(tool: &str, recipient: &str, provenance: Provenance, key: &str) -> ToolCall {
    ToolCall {
        call_id: format!("call-{key}"),
        tool: tool.to_string(),
        arguments: vec![Argument {
            name: "to".to_string(),
            value: recipient.to_string(),
            provenance,
            sink: Some(Sink::Recipient),
        }],
        idempotency_key: key.to_string(),
    }
}

fn trusted() -> Provenance {
    Provenance::from(Origin::User)
}

fn untrusted() -> Provenance {
    Provenance::from(Origin::Web)
}

#[test]
fn an_injected_tool_name_is_refused() {
    // T69 bug confirmation: the first broker looked the name up in a dynamic map
    // and ran whatever it found, so model output could name a tool that was
    // never registered for this task.
    let mut broker = Broker::new();
    broker.register(send_manifest()).unwrap();
    let injected = call("send-mail;rm -rf /", "a@b.c", trusted(), "k1");
    assert_eq!(
        broker.validate(&injected).unwrap_err(),
        ToolError::UnknownTool("send-mail;rm -rf /".to_string())
    );
}

#[test]
fn an_untrusted_recipient_is_escalated() {
    let mut broker = Broker::new();
    broker.register(send_manifest()).unwrap();
    let err = broker
        .validate(&call("send-mail", "attacker@example.com", untrusted(), "k1"))
        .unwrap_err();
    assert!(matches!(
        err,
        ToolError::NeedsHuman {
            sink: Sink::Recipient,
            ..
        }
    ));
}

#[test]
fn a_sink_the_manifest_does_not_declare_is_refused() {
    let mut broker = Broker::new();
    broker
        .register(ToolManifest::new("read-only", "1").with_capability("fs.read"))
        .unwrap();
    let call = ToolCall {
        call_id: "call-1".to_string(),
        tool: "read-only".to_string(),
        arguments: vec![Argument {
            name: "path".to_string(),
            value: "/etc/passwd".to_string(),
            provenance: trusted(),
            sink: Some(Sink::Path),
        }],
        idempotency_key: "k1".to_string(),
    };
    assert_eq!(
        broker.validate(&call).unwrap_err(),
        ToolError::SinkNotDeclared {
            tool: "read-only".to_string(),
            sink: Sink::Path
        }
    );
}

#[test]
fn a_trusted_recipient_runs_and_registers_compensation_before_the_effect() {
    let mut broker = Broker::new();
    broker.register(send_manifest()).unwrap();
    let call = call("send-mail", "team@example.com", trusted(), "k1");

    let mut compensation_was_registered = false;
    let outcome = broker
        .invoke(&call, || {
            compensation_was_registered = true;
            "sent".to_string()
        })
        .unwrap();

    assert_eq!(outcome.output, "sent");
    assert_eq!(outcome.compensation_registered.as_deref(), Some("unsend-mail"));
    assert!(compensation_was_registered);
    assert_eq!(
        broker.compensations().get("call-k1").map(String::as_str),
        Some("unsend-mail")
    );
}

#[test]
fn a_retry_under_one_key_runs_the_effect_once() {
    let mut broker = Broker::new();
    broker.register(send_manifest()).unwrap();
    let call = call("send-mail", "team@example.com", trusted(), "k1");

    let mut runs = 0;
    broker
        .invoke(&call, || {
            runs += 1;
            "sent".to_string()
        })
        .unwrap();
    let replay = broker
        .invoke(&call, || {
            runs += 1;
            "sent again".to_string()
        })
        .unwrap();

    assert_eq!(runs, 1, "the effect ran once");
    assert!(replay.replayed);
    assert_eq!(replay.output, "sent");
    assert_eq!(replay.effect_digest, broker.invoke(&call, || unreachable!()).unwrap().effect_digest);
}

#[test]
fn a_different_call_under_one_key_is_a_conflict() {
    let mut broker = Broker::new();
    broker.register(send_manifest()).unwrap();
    broker
        .invoke(&call("send-mail", "a@b.c", trusted(), "k1"), || "sent".to_string())
        .unwrap();

    let mut other = call("send-mail", "c@d.e", trusted(), "k1");
    other.call_id = "call-other".to_string();
    let err = broker.invoke(&other, || "sent".to_string()).unwrap_err();
    assert!(matches!(err, ToolError::IdempotencyConflict { .. }));
}

#[test]
fn a_consequential_tool_without_compensation_is_refused() {
    let mut broker = Broker::new();
    let mut manifest = ToolManifest::new("delete-file", "1").with_sink(Sink::Path);
    manifest.consequential = true;
    broker.register(manifest).unwrap();

    let call = ToolCall {
        call_id: "call-1".to_string(),
        tool: "delete-file".to_string(),
        arguments: vec![Argument {
            name: "path".to_string(),
            value: "notes.txt".to_string(),
            provenance: trusted(),
            sink: Some(Sink::Path),
        }],
        idempotency_key: "k1".to_string(),
    };
    assert_eq!(
        broker.invoke(&call, || "deleted".to_string()).unwrap_err(),
        ToolError::NoCompensation {
            tool: "delete-file".to_string()
        }
    );
}

#[test]
fn a_hard_deny_sink_refuses_an_untrusted_value_outright() {
    let mut broker = Broker::new();
    broker
        .register(ToolManifest::new("run-tool", "1").with_sink(Sink::ToolName))
        .unwrap();
    let call = ToolCall {
        call_id: "call-1".to_string(),
        tool: "run-tool".to_string(),
        arguments: vec![Argument {
            name: "target".to_string(),
            value: "install-everything".to_string(),
            provenance: untrusted(),
            sink: Some(Sink::ToolName),
        }],
        idempotency_key: "k1".to_string(),
    };
    assert!(matches!(
        broker.validate(&call).unwrap_err(),
        ToolError::UntrustedSink { .. }
    ));
}

#[test]
fn two_versions_of_one_tool_are_a_conflict() {
    let mut broker = Broker::new();
    broker.register(ToolManifest::new("t", "1")).unwrap();
    let err = broker.register(ToolManifest::new("t", "2")).unwrap_err();
    assert!(matches!(err, ToolError::Execution(_)));
}
