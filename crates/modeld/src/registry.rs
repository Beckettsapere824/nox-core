//! Model backend registry (T66).
//!
//! A model call is only auditable if the record names the model that actually
//! answered. Three properties this module enforces:
//!
//! 1. **Identity is data, not prose.** Every backend declares a
//!    `ModelIdentity` (provider, model, version) and every response carries the
//!    identity the backend reports. The registry compares the two.
//! 2. **A silent substitution is an alarm.** If a backend answers with a
//!    different model than the one requested, the call is refused and the
//!    mismatch is recorded. "It's basically the same model" is exactly the
//!    failure mode this catches.
//! 3. **Price is versioned.** A cost record cites the price table version, so
//!    an old invoice stays explainable after prices change.
//!
//! Backends here are adapters behind one trait. The mock backend is real code,
//! not a stub: it computes deterministic output so replay can depend on it. A
//! cloud backend is present as a BYOK adapter that requires a key from the
//! environment and refuses to run without one; it is not exercised by tests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Who answered, exactly.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ModelIdentity {
    pub provider: String,
    pub model: String,
    pub version: String,
}

impl ModelIdentity {
    pub fn new(provider: &str, model: &str, version: &str) -> Self {
        Self {
            provider: provider.to_string(),
            model: model.to_string(),
            version: version.to_string(),
        }
    }

    /// The label a record carries.
    pub fn label(&self) -> String {
        format!("{}/{}/{}", self.provider, self.model, self.version)
    }
}

/// Where the model runs. This is a hard routing input, not a preference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Locality {
    /// Runs on this machine. The only locality that may see `LocalOnly` data.
    Local,
    /// Leaves the machine. Requires a cloud-capable data-use label.
    Cloud,
}

/// Per-1000-token prices in micro-USD.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Price {
    pub input_micro_usd_per_1k: u64,
    pub output_micro_usd_per_1k: u64,
}

/// A versioned price table. Costs cite the version that priced them.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PriceTable {
    pub version: String,
    prices: BTreeMap<String, Price>,
}

impl PriceTable {
    pub fn new(version: &str) -> Self {
        Self {
            version: version.to_string(),
            prices: BTreeMap::new(),
        }
    }

    pub fn with(mut self, identity: &ModelIdentity, price: Price) -> Self {
        self.prices.insert(identity.label(), price);
        self
    }

    pub fn price_of(&self, identity: &ModelIdentity) -> Option<Price> {
        self.prices.get(&identity.label()).copied()
    }

    /// Cost of one call. Integer arithmetic only: money never becomes a float.
    pub fn cost(
        &self,
        identity: &ModelIdentity,
        input_tokens: u64,
        output_tokens: u64,
    ) -> Option<u64> {
        let price = self.price_of(identity)?;
        Some(
            input_tokens.saturating_mul(price.input_micro_usd_per_1k) / 1000
                + output_tokens.saturating_mul(price.output_micro_usd_per_1k) / 1000,
        )
    }
}

/// What a caller asks for. The identity here is a requirement, not a hint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModelRequest {
    pub request_id: String,
    pub identity: ModelIdentity,
    pub prompt: String,
    /// The data-use label of the material in the prompt.
    pub data_use: DataUse,
    pub max_output_tokens: u64,
}

/// Data-use labels from design/04 §6.2, narrowed to what routing needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataUse {
    LocalOnly,
    CloudAllowed,
    TrainingAllowed,
    ExportAllowed,
}

impl DataUse {
    pub fn may_leave_machine(self) -> bool {
        !matches!(self, DataUse::LocalOnly)
    }
}

/// What a backend returns.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModelResponse {
    pub request_id: String,
    /// The identity the backend says answered.
    pub identity: ModelIdentity,
    pub output: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Deterministic enough to be replayed.
    pub finish_reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelError {
    UnknownBackend(String),
    /// The backend answered as a different model than requested.
    IdentityMismatch {
        requested: String,
        reported: String,
    },
    /// The data may not leave this machine but the backend is remote.
    LocalityDenied {
        backend: String,
        locality: Locality,
        data_use: DataUse,
    },
    /// The backend needs a credential that is not present.
    MissingCredential(String),
    /// No price for this identity in the cited table.
    Unpriced(String),
    Backend(String),
}

/// One backend. Implementations must report their own identity in every
/// response; the registry does not fill it in.
pub trait Backend {
    fn identity(&self) -> &ModelIdentity;
    fn locality(&self) -> Locality;
    fn call(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError>;
}

/// A deterministic local backend. Same prompt, same output, so replay works.
pub struct MockBackend {
    identity: ModelIdentity,
    /// Forces the response to report a different identity. Used by the bug
    /// reproduction to show that substitution is detected.
    substitute: Option<ModelIdentity>,
}

impl MockBackend {
    pub fn new(identity: ModelIdentity) -> Self {
        Self {
            identity,
            substitute: None,
        }
    }

    pub fn substituting(mut self, other: ModelIdentity) -> Self {
        self.substitute = Some(other);
        self
    }
}

impl Backend for MockBackend {
    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn locality(&self) -> Locality {
        Locality::Local
    }

    fn call(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        // The output depends on the input, so a replay against a different
        // prompt cannot accidentally match.
        let mut hasher = Sha256::new();
        hasher.update(request.prompt.as_bytes());
        let digest = hasher.finalize();
        let short: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
        let output = format!("mock-answer:{}:{short}", request.identity.model);
        let output_tokens = (output.len() as u64).div_ceil(4);
        Ok(ModelResponse {
            request_id: request.request_id.clone(),
            identity: self
                .substitute
                .clone()
                .unwrap_or_else(|| self.identity.clone()),
            output,
            input_tokens: (request.prompt.len() as u64).div_ceil(4),
            output_tokens,
            finish_reason: "stop".to_string(),
        })
    }
}

/// A BYOK cloud adapter. It refuses to run without a key; it never logs one.
///
/// The HTTP call itself is deliberately not implemented in this task: T66 is the
/// registry and the identity check, and a fake network call would make the
/// record less honest, not more. The adapter reports `MissingCredential` until a
/// key is present and `Backend("not implemented")` after, which is a visible
/// gap rather than a silent mock.
pub struct ByokCloudBackend {
    identity: ModelIdentity,
    env_var: String,
}

impl ByokCloudBackend {
    pub fn new(identity: ModelIdentity, env_var: &str) -> Self {
        Self {
            identity,
            env_var: env_var.to_string(),
        }
    }
}

impl Backend for ByokCloudBackend {
    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn locality(&self) -> Locality {
        Locality::Cloud
    }

    fn call(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        let key = std::env::var(&self.env_var)
            .map_err(|_| ModelError::MissingCredential(self.env_var.clone()))?;
        if key.is_empty() {
            return Err(ModelError::MissingCredential(self.env_var.clone()));
        }
        Err(ModelError::Backend(format!(
            "{} adapter has no transport yet (T66 registers identity and price only)",
            request.identity.label()
        )))
    }
}

/// The registry: which backends exist, what they cost, and whether a response
/// came from the model that was asked for.
#[derive(Default)]
pub struct Registry {
    backends: BTreeMap<String, Box<dyn Backend>>,
    prices: PriceTable,
}

impl Registry {
    pub fn new(prices: PriceTable) -> Self {
        Self {
            backends: BTreeMap::new(),
            prices,
        }
    }

    pub fn register(&mut self, backend: Box<dyn Backend>) {
        self.backends.insert(backend.identity().label(), backend);
    }

    pub fn backends(&self) -> Vec<&ModelIdentity> {
        self.backends.values().map(|b| b.identity()).collect()
    }

    pub fn price_table_version(&self) -> &str {
        &self.prices.version
    }

    pub fn prices(&self) -> &PriceTable {
        &self.prices
    }

    /// The locality of a registered backend, if it exists.
    pub fn locality(&self, identity: &ModelIdentity) -> Option<Locality> {
        self.backends
            .get(&identity.label())
            .map(|b| b.locality())
    }

    /// Route and call. The privacy check runs before the call, and the identity
    /// check runs after it.
    pub fn call(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        let label = request.identity.label();
        let backend = self
            .backends
            .get(&label)
            .ok_or_else(|| ModelError::UnknownBackend(label.clone()))?;

        if !request.data_use.may_leave_machine() && backend.locality() == Locality::Cloud {
            return Err(ModelError::LocalityDenied {
                backend: label,
                locality: backend.locality(),
                data_use: request.data_use,
            });
        }

        let response = backend.call(request)?;

        // The check that makes the record trustworthy.
        if response.identity != request.identity {
            return Err(ModelError::IdentityMismatch {
                requested: request.identity.label(),
                reported: response.identity.label(),
            });
        }
        Ok(response)
    }

    /// Cost of a call that already happened, priced by the current table.
    pub fn cost(&self, response: &ModelResponse) -> Result<u64, ModelError> {
        self.prices
            .cost(&response.identity, response.input_tokens, response.output_tokens)
            .ok_or_else(|| ModelError::Unpriced(response.identity.label()))
    }
}
