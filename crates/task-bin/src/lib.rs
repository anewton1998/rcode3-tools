//! Task binaries for the rcode3-tools workspace.
//!
//! The library half holds the pure, offline-testable logic and the shared CLI
//! plumbing; the binary half (`src/bin/*.rs`) is a thin CLI over it. Pipeline
//! design and operational invariants live in `crates/task-bin/src/README.md`.
//!
//! Modules: [`cli`], [`geofeed`], [`geofeed_export`], [`nro`],
//! [`nro_dequeue`], [`nro_queue`], [`nro_store`], [`psl`], [`shutdown`],
//! [`stale`], [`taskrun`].

pub mod cli;
pub mod geofeed;
pub mod geofeed_export;
pub mod nro;
pub mod nro_dequeue;
pub mod nro_queue;
pub mod nro_store;
pub mod psl;
pub mod shutdown;
pub mod stale;
pub mod taskrun;
