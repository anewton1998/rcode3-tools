//! Task binaries for the rcode3-tools workspace.
//!
//! The library half holds the pure, offline-testable logic and the shared CLI
//! plumbing; the binary half (`src/bin/*.rs`) is a thin CLI over it. Each file in
//! `src/bin/` is auto-discovered by Cargo as its own binary, so adding a new
//! task tool means dropping a new `src/bin/<name>.rs` that leans on these
//! modules — no `Cargo.toml` churn required.
//!
//! Modules:
//! - [`psl`] — the Public Suffix List extract / RDAP-gate / render pipeline
//!   behind the `psl-extract` binary.
//! - [`nro`] — the URL, timestamped-filename builder, payload guard and
//!   record classifiers shared by the `nro-extended-stats` and `nro-enqueue`
//!   binaries.
//! - [`nro_store`] — the producer-side delegation-table loader behind
//!   `nro-extended-stats` (UPSERTs the parsed records into the `db` crate's
//!   `nro_ip_networks` / `nro_asn_allocations` tables).
//! - [`nro_queue`] — the Postgres-backed enqueue pipeline behind the
//!   `nro-enqueue` binary (writes to the `db` crate's `queue_jobs` table).
//! - [`nro_dequeue`] — the RDAP-querying dequeue pipeline behind the
//!   `nro-dequeue` binary (claims from `queue_jobs`, stores results in
//!   `rdap_results`).
//! - [`geofeed`] — RFC 8805 validation of downloaded geofeed files, used by
//!   the dequeue pipeline to reject non-geofeed payloads before storing them.
//! - [`shutdown`] — the cooperative [`shutdown::Shutdown`] flag and termination
//!   signal handler that let a long-running worker drain gracefully on SIGTERM.
//! - [`stale`] — the guarded stale-result sweep (rows no same-registry NRO
//!   delegation contains) shared by `nro-dequeue`'s drain-edge purge and the
//!   `geofeed-purge` binary.
//! - [`taskrun`] — run-history recording over [`db::task_runs`]: each binary
//!   publishes a summary row, and `nro-enqueue` reads `nro-dequeue`'s live
//!   state to gate itself on the worker being idle.
//! - [`cli`] — shared plumbing (HTTP client, one-shot fetch, streaming
//!   download, exit-code wrapper) reused by every binary so they stay thin.

pub mod cli;
pub mod geofeed;
pub mod nro;
pub mod nro_dequeue;
pub mod nro_queue;
pub mod nro_store;
pub mod psl;
pub mod shutdown;
pub mod stale;
pub mod taskrun;
