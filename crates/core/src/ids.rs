use serde::{Deserialize, Serialize};

use crate::CoreError;

macro_rules! id_type {
    ($name:ident, $label:literal) => {
        #[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
                let value = value.into();
                if value.is_empty() {
                    return Err(CoreError::EmptyId {
                        id_kind: $label.to_string(),
                    });
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

id_type!(PrincipalId, "principal");
id_type!(ProgramId, "program");
id_type!(InstanceId, "instance");
id_type!(ProcessId, "process");

/// Content digest of an immutable agent program.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProgramDigest(String);

impl ProgramDigest {
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let value = value.into();
        if value.is_empty() {
            return Err(CoreError::EmptyId {
                id_kind: "digest".to_string(),
            });
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}
