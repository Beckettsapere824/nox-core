use crate::taint::{
    check_sink, check_sink_uses, requires_demotion, Origin, Provenance, Sink, SinkDecision, SinkUse,
};
use crate::span::Span;

#[test]
fn untrusted_path_to_fs_write_is_refused() {
    // T37 bug confirmation: before the sink policy, an untrusted path went
    // straight into a write. It must now escalate or deny.
    let prov = Provenance::from(Origin::Mail);
    let decision = check_sink(Sink::Path, "/home/rick/.ssh/id_rsa", &prov);
    assert!(
        matches!(decision, SinkDecision::NeedsHuman { .. }),
        "untrusted path must escalate, got {decision:?}"
    );
}

#[test]
fn untrusted_tool_name_is_hard_denied() {
    let prov = Provenance::from(Origin::Web);
    let decision = check_sink(Sink::ToolName, "delete_everything", &prov);
    match decision {
        SinkDecision::Deny { sink, value, labels } => {
            assert_eq!(sink, Sink::ToolName);
            assert_eq!(value, "delete_everything");
            assert!(labels.contains(&"web"));
        }
        other => panic!("tool name must be denied, got {other:?}"),
    }
}

#[test]
fn trusted_values_pass_every_sink() {
    let prov = Provenance::trusted();
    for sink in [
        Sink::ToolName,
        Sink::Path,
        Sink::Recipient,
        Sink::Amount,
        Sink::Code,
        Sink::Policy,
        Sink::Url,
        Sink::Command,
    ] {
        assert_eq!(check_sink(sink, "x", &prov), SinkDecision::Allow);
    }
}

#[test]
fn user_confirmation_clears_taint_but_model_output_does_not() {
    let mail = Provenance::from(Origin::Mail);
    let confirmed = mail.confirmed_by_user();
    assert!(!confirmed.is_untrusted(), "user confirmation must clear taint");
    assert_eq!(
        check_sink(Sink::Recipient, "friend@example.com", &confirmed),
        SinkDecision::Allow
    );

    // A model value is untrusted on its own: the model is not a human.
    let model = Provenance::from(Origin::Model);
    assert!(model.is_untrusted());
    // A model value that also touched the web stays untrusted.
    let mixed = model.union(&Provenance::from(Origin::Web));
    assert!(mixed.is_untrusted());
}

#[test]
fn provenance_union_only_accumulates() {
    let a = Provenance::from(Origin::User);
    let b = Provenance::from(Origin::Web);
    let both = a.union(&b);
    assert!(both.is_untrusted(), "union with web must be untrusted");
    let mut labels = both.labels();
    labels.sort();
    assert_eq!(labels, vec!["user", "web"]);
}

#[test]
fn recipient_and_amount_escalate_rather_than_deny() {
    let prov = Provenance::from(Origin::Mail);
    for sink in [Sink::Recipient, Sink::Amount, Sink::Url] {
        assert!(
            matches!(
                check_sink(sink, "x", &prov),
                SinkDecision::NeedsHuman { .. }
            ),
            "{sink:?} should escalate"
        );
    }
}

#[test]
fn report_separates_denials_from_escalations() {
    let uses = vec![
        SinkUse {
            sink: Sink::Path,
            value: "repo/src/a".to_string(),
            provenance: Provenance::from(Origin::Mail),
            span: Span::new(0, 4),
        },
        SinkUse {
            sink: Sink::ToolName,
            value: "shell".to_string(),
            provenance: Provenance::from(Origin::Web),
            span: Span::new(10, 14),
        },
    ];
    let report = check_sink_uses(&uses);
    assert!(report.has_denials());
    assert_eq!(report.denials.len(), 1);
    assert_eq!(report.escalations.len(), 1);
    assert!(!report.is_clean());
}

#[test]
fn reading_untrusted_sources_demotes_the_instance() {
    assert!(requires_demotion(Origin::Web));
    assert!(requires_demotion(Origin::Mail));
    assert!(requires_demotion(Origin::Tool));
    assert!(!requires_demotion(Origin::User));
    assert!(!requires_demotion(Origin::System));
}
