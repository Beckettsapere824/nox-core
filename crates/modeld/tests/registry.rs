//! T66: a backend that answers as another model is caught, locality is checked,
//! and a missing credential is reported rather than faked.

use modeld::registry::{
    ByokCloudBackend, DataUse, MockBackend, ModelError, ModelIdentity, ModelRequest, Price,
    PriceTable, Registry,
};

fn local() -> ModelIdentity {
    ModelIdentity::new("local", "small", "1")
}

fn cloud() -> ModelIdentity {
    ModelIdentity::new("vendor", "large", "2026-12")
}

fn registry() -> Registry {
    let prices = PriceTable::new("prices-2026-12")
        .with(
            &local(),
            Price {
                input_micro_usd_per_1k: 100,
                output_micro_usd_per_1k: 200,
            },
        )
        .with(
            &cloud(),
            Price {
                input_micro_usd_per_1k: 3_000,
                output_micro_usd_per_1k: 9_000,
            },
        );
    let mut registry = Registry::new(prices);
    registry.register(Box::new(MockBackend::new(local())));
    registry.register(Box::new(ByokCloudBackend::new(cloud(), "NOX_TEST_CLOUD_KEY")));
    registry
}

fn request(identity: ModelIdentity, data_use: DataUse, prompt: &str) -> ModelRequest {
    ModelRequest {
        request_id: "req-1".to_string(),
        identity,
        prompt: prompt.to_string(),
        data_use,
        max_output_tokens: 256,
    }
}

#[test]
fn a_backend_that_answers_as_another_model_is_caught() {
    // T66 bug confirmation: the first registry filled in the requested identity
    // instead of the reported one, so a substituted backend produced a record
    // that named the model the caller asked for.
    let mut registry = Registry::new(PriceTable::new("prices-1").with(
        &local(),
        Price {
            input_micro_usd_per_1k: 1,
            output_micro_usd_per_1k: 1,
        },
    ));
    registry.register(Box::new(
        MockBackend::new(local()).substituting(ModelIdentity::new("vendor", "large", "secret")),
    ));

    let err = registry
        .call(&request(local(), DataUse::CloudAllowed, "hello"))
        .unwrap_err();
    match err {
        ModelError::IdentityMismatch { requested, reported } => {
            assert_eq!(requested, "local/small/1");
            assert_eq!(reported, "vendor/large/secret");
        }
        other => panic!("expected an identity mismatch, got {other:?}"),
    }
}

#[test]
fn local_only_data_never_reaches_a_cloud_backend() {
    let registry = registry();
    let err = registry
        .call(&request(cloud(), DataUse::LocalOnly, "private"))
        .unwrap_err();
    assert!(matches!(err, ModelError::LocalityDenied { .. }));
}

#[test]
fn a_cloud_backend_without_a_key_reports_the_missing_credential() {
    let registry = registry();
    let err = registry
        .call(&request(cloud(), DataUse::CloudAllowed, "hello"))
        .unwrap_err();
    assert_eq!(
        err,
        ModelError::MissingCredential("NOX_TEST_CLOUD_KEY".to_string())
    );
}

#[test]
fn the_mock_backend_is_deterministic() {
    let registry = registry();
    let a = registry
        .call(&request(local(), DataUse::LocalOnly, "same prompt"))
        .unwrap();
    let b = registry
        .call(&request(local(), DataUse::LocalOnly, "same prompt"))
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(a.identity, local());
}

#[test]
fn an_unpriced_model_is_reported_not_priced_at_zero() {
    let mut registry = Registry::new(PriceTable::new("empty"));
    registry.register(Box::new(MockBackend::new(local())));
    let response = registry
        .call(&request(local(), DataUse::LocalOnly, "hello"))
        .unwrap();
    assert_eq!(
        registry.cost(&response).unwrap_err(),
        ModelError::Unpriced("local/small/1".to_string())
    );
}

#[test]
fn an_unknown_backend_is_reported() {
    let registry = registry();
    let err = registry
        .call(&request(
            ModelIdentity::new("nobody", "nothing", "0"),
            DataUse::CloudAllowed,
            "hello",
        ))
        .unwrap_err();
    assert!(matches!(err, ModelError::UnknownBackend(_)));
}
