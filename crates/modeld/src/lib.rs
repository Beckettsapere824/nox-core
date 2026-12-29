//! modeld: model registry, routing, budget settlement and oracle records.
//!
//! T66 the backend registry and identity check; T67 routing with privacy and
//! budget; T68 oracle step recording and replay.

pub mod oracle;
pub mod registry;
pub mod routing;

pub const CRATE_NAME: &str = "modeld";
