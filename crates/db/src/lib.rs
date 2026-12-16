//! Generic Postgres access layer for the rcode3-tools workspace.
//!
//! Built on sqlx with **runtime queries** (no compile-time `DATABASE_URL`
//! requirement) and rustls TLS. The [`Db`] handle wraps a cloneable `PgPool`
//! (cheap to share via axum `State`) and always applies migrations on connect.
//!
//! Design commentary for the Rust API lives in `crates/db/src/README.md`;
//! schema rationale lives in `crates/db/migrations/README.md`.
//!
//! Modules:
//! - [`error`] — the [`DbError`](error::DbError) enum and [`Result`](error::Result) alias.
//! - [`config`] — [`DbConfig`](config::DbConfig) (explicit settings; no env reading).
//! - [`env`] — [`database_url_from_env`](env::database_url_from_env) (fail-fast
//!   `DATABASE_URL` reading for binaries that require a database).
//! - [`pool`] — the [`Db`](pool::Db) handle (connect + migrate).
//! - [`queue`] — a generic, topic-partitioned durable job queue.
//! - [`results`] — the RDAP result store (latest-per-address `inet` upsert).
//! - [`geofeed`] — per-line geofeed entry store, queryable by `inet`
//!   containment, registry, and country.
//! - [`geofeed_errors`] — geofeed problem store (fetch/parse failures).
//! - [`rdap_errors`] — RDAP-query problem store.
//! - [`psl`] — Public Suffix List store + scope resolution.
//! - [`nro`] — NRO extended delegated-stats store (IP networks + ASN ranges).
//! - [`task_runs`] — run-history / dashboard store.
//! - [`metrics`] — hourly dequeue-rate store.
//! - [`testutil`] — testcontainers-backed `fresh_db()` (only with the
//!   `testutil` feature).

pub mod config;
pub mod env;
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
pub use env::database_url_from_env;
pub use error::{DbError, Result};
pub use pool::Db;
