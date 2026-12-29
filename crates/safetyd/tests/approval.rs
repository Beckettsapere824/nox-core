use safetyd::approval::{action_digest, ApprovalBook, ApprovalError, TokenStatus};

#[test]
fn approving_one_action_does_not_authorize_another() {
    // T47 bug confirmation: the first version matched on tool name only, so an
    // approval for one recipient authorized a different one.
    let mut book = ApprovalBook::new(1_000);
    let digest_a = action_digest(&[("tool", "mail.send"), ("to", "alice@example.com")]);
    let digest_b = action_digest(&[("tool", "mail.send"), ("to", "mallory@example.com")]);

    let token = book.request(&digest_a, "p-thinking", 300);
    book.decide(&token.token_id, true, &digest_a).unwrap();

    // The approved digest works.
    assert!(book.is_approved(&digest_a));
    // The other recipient does not.
    assert!(!book.is_approved(&digest_b));
    assert_eq!(
        book.consume(&token.token_id, &digest_b).unwrap_err(),
        ApprovalError::DigestMismatch {
            token: token.token_id.clone(),
            approved: digest_a.clone(),
            presented: digest_b.clone(),
        }
    );
}

#[test]
fn a_token_is_single_use() {
    let mut book = ApprovalBook::new(1_000);
    let digest = action_digest(&[("tool", "shell.run"), ("cmd", "cargo test")]);
    let token = book.request(&digest, "p-thinking", 300);
    book.decide(&token.token_id, true, &digest).unwrap();

    book.consume(&token.token_id, &digest).expect("first use");
    let err = book.consume(&token.token_id, &digest).unwrap_err();
    assert!(matches!(err, ApprovalError::AlreadyDecided(_)));
    assert_eq!(book.token(&token.token_id).unwrap().status, TokenStatus::Consumed);
}

#[test]
fn a_replayed_approval_is_refused() {
    let mut book = ApprovalBook::new(1_000);
    let digest = action_digest(&[("tool", "mail.send"), ("to", "a@example.com")]);
    let token = book.request(&digest, "p-thinking", 300);
    book.decide(&token.token_id, true, &digest).unwrap();
    book.consume(&token.token_id, &digest).unwrap();
    // Replay after consumption must fail, not silently succeed.
    assert!(book.consume(&token.token_id, &digest).is_err());
    assert!(!book.is_approved(&digest), "a consumed token is not approval");
}

#[test]
fn tampered_parameters_at_decision_time_are_refused() {
    let mut book = ApprovalBook::new(1_000);
    let requested = action_digest(&[("tool", "pay"), ("amount", "10.00usd")]);
    let tampered = action_digest(&[("tool", "pay"), ("amount", "1000.00usd")]);
    let token = book.request(&requested, "p-thinking", 300);

    // The human is shown the tampered digest: refuse rather than approve one
    // thing and execute another.
    let err = book.decide(&token.token_id, true, &tampered).unwrap_err();
    assert!(matches!(err, ApprovalError::DigestMismatch { .. }));
    assert_eq!(book.token(&token.token_id).unwrap().status, TokenStatus::Pending);
}

#[test]
fn expiry_invalidates_pending_and_approved_tokens() {
    let mut book = ApprovalBook::new(1_000);
    let digest = action_digest(&[("tool", "x"), ("arg", "y")]);
    let token = book.request(&digest, "p-thinking", 60);
    book.decide(&token.token_id, true, &digest).unwrap();

    // Move past the deadline.
    book.set_now(1_061);
    assert!(!book.is_approved(&digest), "an expired approval is not approval");

    // Sweeping reports the token and marks it expired.
    let expired = book.sweep_expired();
    assert!(expired.contains(&token.token_id));
    assert_eq!(
        book.token(&token.token_id).unwrap().status,
        TokenStatus::Expired
    );

    // A second sweep has nothing left to report.
    assert!(book.sweep_expired().is_empty());
    assert!(matches!(
        book.consume(&token.token_id, &digest).unwrap_err(),
        ApprovalError::Expired(_)
    ));
}

#[test]
fn consuming_an_overdue_token_marks_it_expired() {
    let mut book = ApprovalBook::new(1_000);
    let digest = action_digest(&[("tool", "x"), ("arg", "z")]);
    let token = book.request(&digest, "p-thinking", 30);
    book.decide(&token.token_id, true, &digest).unwrap();
    book.set_now(2_000);
    assert!(matches!(
        book.consume(&token.token_id, &digest).unwrap_err(),
        ApprovalError::Expired(_)
    ));
    assert_eq!(
        book.token(&token.token_id).unwrap().status,
        TokenStatus::Expired,
        "a refused overdue token must be recorded as expired, not left approved"
    );
}

#[test]
fn rejection_is_terminal() {
    let mut book = ApprovalBook::new(1_000);
    let digest = action_digest(&[("tool", "x"), ("arg", "y")]);
    let token = book.request(&digest, "p-thinking", 300);
    book.decide(&token.token_id, false, &digest).unwrap();
    assert_eq!(book.token(&token.token_id).unwrap().status, TokenStatus::Rejected);
    assert!(matches!(
        book.consume(&token.token_id, &digest).unwrap_err(),
        ApprovalError::Rejected(_)
    ));
    // Re-deciding the same token is refused.
    assert!(matches!(
        book.decide(&token.token_id, true, &digest).unwrap_err(),
        ApprovalError::AlreadyDecided(_)
    ));
}

#[test]
fn pending_token_cannot_be_consumed() {
    let mut book = ApprovalBook::new(1_000);
    let digest = action_digest(&[("tool", "x"), ("arg", "y")]);
    let token = book.request(&digest, "p-thinking", 300);
    assert!(!book.is_approved(&digest));
    assert!(book.consume(&token.token_id, &digest).is_err());
}

#[test]
fn digest_binds_capability_and_budget_too() {
    // The digest covers the whole consequential action, not just its name.
    let base = action_digest(&[
        ("tool", "pay"),
        ("amount", "10.00usd"),
        ("cap", "cap-0001"),
        ("budget", "acct-7"),
    ]);
    let other_cap = action_digest(&[
        ("tool", "pay"),
        ("amount", "10.00usd"),
        ("cap", "cap-0002"),
        ("budget", "acct-7"),
    ]);
    assert_ne!(base, other_cap);
}
