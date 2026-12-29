//! T72: a credential never reaches the workspace, the environment or the log,
//! and revocation takes effect on the next call.

use toolbroker::vault::{Placeholder, Vault, VaultError};

const SECRET: &str = "sk-test-2f8a1c-do-not-leak";

#[test]
fn the_real_secret_never_appears_in_what_the_agent_holds() {
    // T72 bug confirmation: the first version put the credential in the worker's
    // environment, so any tool that printed `env` leaked it.
    let mut vault = Vault::new();
    let placeholder = vault.store("openai", SECRET, "p-thinking");
    assert_eq!(placeholder.token, "${secret:openai}");
    assert!(!placeholder.token.contains(SECRET));

    let body = format!("Authorization: Bearer {}", placeholder.token);
    let injected = vault.inject(&placeholder, "p-thinking", &body).unwrap();
    assert!(injected.contains(SECRET), "injection is the only place the value exists");

    // Everything the broker records is redacted.
    let record = vault.redact(&injected);
    assert!(!record.contains(SECRET));
    assert!(record.contains("[redacted]"));

    // The leak check on a workspace body.
    assert!(vault.leaked(&record).is_empty());
    assert_eq!(vault.leaked(&injected).len(), 1);
}

#[test]
fn a_revoked_credential_fails_on_the_next_call() {
    let mut vault = Vault::new();
    let placeholder = vault.store("api", SECRET, "p-thinking");
    let body = format!("key={}", placeholder.token);
    assert!(vault.inject(&placeholder, "p-thinking", &body).is_ok());

    assert!(vault.revoke("api"));
    assert_eq!(
        vault.inject(&placeholder, "p-thinking", &body).unwrap_err(),
        VaultError::Revoked("api".to_string())
    );
}

#[test]
fn another_principal_cannot_use_the_placeholder() {
    let mut vault = Vault::new();
    let placeholder = vault.store("api", SECRET, "p-thinking");
    let body = format!("key={}", placeholder.token);
    let err = vault.inject(&placeholder, "inst-coding", &body).unwrap_err();
    assert!(matches!(err, VaultError::NotOwner { .. }));
}

#[test]
fn a_body_without_the_placeholder_is_refused_not_sent_literally() {
    let mut vault = Vault::new();
    let placeholder = vault.store("api", SECRET, "p-thinking");
    let err = vault
        .inject(&placeholder, "p-thinking", "no placeholder here")
        .unwrap_err();
    assert!(matches!(err, VaultError::PlaceholderAbsent { .. }));
}

#[test]
fn an_unknown_placeholder_is_reported() {
    let vault = Vault::new();
    let placeholder = Placeholder::new("nothing");
    assert_eq!(
        vault
            .inject(&placeholder, "p-thinking", "${secret:nothing}")
            .unwrap_err(),
        VaultError::Unknown("nothing".to_string())
    );
}

#[test]
fn the_environment_does_not_hold_a_stored_secret() {
    let mut vault = Vault::new();
    vault.store("api", SECRET, "p-thinking");
    // The test process did not put the secret in its environment, so the scan
    // finds nothing. This is the check that would have caught the bug.
    assert!(vault.leaked_in_environment().is_empty());
}
