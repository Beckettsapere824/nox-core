//! toolbroker: tool registry, builtin workspace tools, credential boundary and
//! device leases.
//!
//! T69 the registry and sink policy; T70 the builtin file/test/command tools;
//! T71 a minimal external tool with no ambient authority; T72 the credential
//! boundary; T73 fake device leases.

pub mod builtin;
pub mod device;
pub mod external;
pub mod registry;
pub mod vault;

pub const CRATE_NAME: &str = "toolbroker";
