//! Generic Postgres access layer for the rcode3-tools workspace.
//!
//! Built on sqlx with **runtime queries** (no compile-time `DATABASE_URL`
//! requirement) and rustls TLS. The [`Db`] handle wraps a cloneable `PgPool`
//! (cheap to share via axum `State`) and always applies migrations on connect.
//!
//! Modules:
//! - [`error`] — the [`DbError`](error::DbError) enum and [`Result`](error::Result) alias.
//! - [`config`] — [`DbConfig`](config::DbConfig) and env-var loading.
//! - [`pool`] — the [`Db`](pool::Db) handle (connect + migrate).
//! - [`queue`] — a generic, topic-partitioned durable job queue (at-least-once,
//!   `FOR UPDATE SKIP LOCKED`, leases + retry).
//! - [`results`] — the RDAP result store (latest-per-address `inet` upsert).
//! - [`geofeed`] — per-line geofeed entry store (each valid RFC 8805 line,
//!   mapped back to its `rdap_results` row, queryable by `inet` containment,
//!   by registry, and by country).
//! - [`geofeed_errors`] — geofeed problem store (fetch failures, file-level
//!   and per-line parse failures, repair warnings), keyed by the RDAP query
//!   network so [`geofeed_errors::find_containing`](geofeed_errors::find_containing)
//!   answers "what is wrong with the geofeed behind this IP", retired by
//!   the same stale-purge sweep as the results.
//! - [`rdap_errors`] — RDAP-query problem store (transport/bootstrap
//!   failures, bad statuses including 404, unparseable bodies), keyed by the
//!   *delegated* network so [`rdap_errors::find_containing`](rdap_errors::find_containing)
//!   answers "what is wrong with the RDAP behind this IP" (the query only
//!   touched the start address, but the block size is reconstructed from
//!   the record), retired by the same stale-purge sweep.
//! - [`psl`] — Public Suffix List (ICANN) store: each suffix line is a row keyed
//!   by its reversed labels, so [`psl::resolve`](psl::resolve) answers whether a
//!   domain is within the scope of a public suffix (and its eTLD / eTLD+1),
//!   optionally restricted by RDAP coverage via [`psl::RdapScope`](psl::RdapScope).
//! - [`nro`] — NRO extended delegated-stats store: IP networks and ASN ranges,
//!   each tied to its holding organization by `(registry, reg_id)`, queryable by
//!   `inet` containment and by organization (and across the two by organization).
//! - [`task_runs`] — run-history / dashboard store: one row per run of a
//!   named task, with live status + heartbeat so tasks can observe each other.
//! - [`metrics`] — hourly dequeue-rate store: one additive row per UTC hour per
//!   RIR, so the drain rate is observable mid-drain rather than only at the end.
//! - [`testutil`] — testcontainers-backed `fresh_db()` (only with the
//!   `testutil` feature).

pub mod config;
pub mod error;
pub mod geofeed;
pub mod geofeed_errors;
pub mod metrics;
pub mod nro;
pub mod pool;
pub mod psl;
pub mod queue;
pub mod rdap_errors;
pub mod results;
pub mod task_runs;

#[cfg(feature = "testutil")]
pub mod testutil;

pub use config::DbConfig;
pub use error::{DbError, Result};
pub use pool::Db;
