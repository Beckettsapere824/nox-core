//! Nox acceptance tests.
//!
//! T95–T98 live in `tests/e2e.rs`. T83/T87/T99 are here: the boot smoke builds a
//! bootable image and reads its console log, because "the image boots" is a claim
//! that needs a boot.

pub mod boot;

pub const CRATE_NAME: &str = "nox-acceptance";
