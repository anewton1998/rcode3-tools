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
//!   mapped back to its `rdap_results` row, queryable by `inet` containment).
//! - [`task_runs`] — run-history / dashboard store: one row per run of a
//!   named task, with live status + heartbeat so tasks can observe each other.
//! - [`testutil`] — testcontainers-backed `fresh_db()` (only with the
//!   `testutil` feature).

pub mod config;
pub mod error;
pub mod geofeed;
pub mod pool;
pub mod queue;
pub mod results;
pub mod task_runs;

#[cfg(feature = "testutil")]
pub mod testutil;

pub use config::DbConfig;
pub use error::{DbError, Result};
pub use pool::Db;
