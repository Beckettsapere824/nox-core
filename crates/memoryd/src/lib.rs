//! memoryd: the durable event log, object store and context compiler.
//! T59 provides the SQLite WAL event log; T60 the content-addressed store;
//! T61 namespaces and visibility; T62 the context compiler; T63 the
//! episode/prediction/outcome/correction chain; T64 replay and snapshots; T65
//! deletion tombstones, propagation and proof.

pub mod context;
pub mod deletion;
pub mod episode;
pub mod index;
pub mod log;
pub mod namespaces;
pub mod replay;
pub mod store;

pub const CRATE_NAME: &str = "memoryd";
