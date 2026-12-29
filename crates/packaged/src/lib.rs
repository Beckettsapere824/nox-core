//! packaged: `.nox` package format, OCI layout, install transactions,
//! capability diff, trial evaluation and rollback.
//!
//! T74 manifest schema; T75 local OCI layout and signature checks; T76 install
//! transactions and the generation pointer; T77 capability diff; T78 trial
//! evaluation gate; T79 upgrade approval and version coexistence; T80 health
//! checks and automatic rollback.

pub mod diff;
pub mod health;
pub mod install;
pub mod layout;
pub mod manifest;
pub mod trial;

pub const CRATE_NAME: &str = "packaged";
