//! Hourly dequeue-rate store (the `dequeue_hourly_metrics` table).
//!
//! A time-resolved companion to [`crate::task_runs`]: where a run row carries
//! one total per run, this table carries one row per **UTC hour per RIR**, so
//! the dequeue drain rate is observable while a multi-day drain is still
//! running rather than only after it finished.
//!
//! Writes are **upsert-additive** on `(bucket, registry)`: a caller hands in the
//! *delta* since its last flush and the row accumulates. That makes the writer
//! crash-tolerant in the way that matters — a worker restarting mid-hour adds its
//! post-restart deltas to the same row instead of clobbering the pre-restart
//! ones, and no baseline needs to be read back first.
//!
//! The two time columns are what make the counters interpretable. Throughput
//! over a wall-clock hour is diluted by however long the worker sat idle, so
//! the row also carries `busy_secs`: the seconds of the window the worker was
//! *not* parked in the idle poll. `processed / busy_secs * 60` is therefore
//! the throughput per non-idle second — never an overstatement of what the
//! registry gave, but not a pure query rate either. Reading that figure against
//! the stored `requests_per_min` (what the worker had *configured* for that
//! hour) is the quickest way to spot a registry throttling below the limit;
//! just confirm against queue depth that a low number means "turned away"
//! rather than "nothing to do".
//!
//! A row with `processed = 0` and a full `idle_secs` is deliberately written
//! rather than skipped: it distinguishes "the worker was alive with nothing to
//! do" from "no worker heartbeat ran in this hour" (no row at all).
//!
//! Schema rationale (which counters mean what, the additive upsert, and the
//! worker-owned retention):
//! `crates/db/migrations/README.md#dequeue_hourly_metrics`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::FromRow;

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// Truncate a UTC instant to the exact start of its hour.
///
/// Writers should pass their bucket through this so every row for an hour is
/// byte-identical and merges into one upsert target. Sub-second precision is
/// dropped deliberately: `timestamptz` keeps only microseconds, so a bucket
/// carrying nanoseconds would not compare equal to the value read back.
///
/// The epoch remainder is used rather than field setters so there is no
/// fallible-component unwrapping; `rem_euclid` keeps it correct for pre-epoch
/// timestamps even though none occur here.
///
/// ```
/// # use chrono::{TimeZone, Utc};
/// let mid = Utc.with_ymd_and_hms(2026, 12, 6, 10, 37, 12).unwrap();
/// let start = Utc.with_ymd_and_hms(2026, 12, 6, 10, 0, 0).unwrap();
/// assert_eq!(db::metrics::hour_bucket(mid), start);
/// ```
pub fn hour_bucket(now: DateTime<Utc>) -> DateTime<Utc> {
    let floored = now.timestamp() - now.timestamp().rem_euclid(3_600);
    // Provable: `now` is already a representable instant, and flooring its
    // epoch seconds cannot leave the representable range.
    DateTime::from_timestamp(floored, 0).expect("an hour-floored epoch is always representable")
}

/// The counters for one closed hour, as handed to [`record`].
///
/// Every counter is a **delta** over the window being closed, not a running
/// total — the upsert adds them to whatever the row already holds.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HourlyDelta {
    /// IP records that reached the query stage.
    pub processed: i64,
    /// RDAP result rows stored.
    pub saved: i64,
    /// Queries answered 404 (permanent absence, no retry consumed).
    pub not_found: i64,
    /// Items that failed at any stage (the four below, summed).
    pub failed: i64,
    /// Failures in the RDAP request itself.
    pub rdap_failed: i64,
    /// RDAP answered a non-storable status — a refusal or an outage.
    pub rdap_status_failed: i64,
    /// Advertised geofeeds that could not be downloaded.
    pub geofeed_failed: i64,
    /// Results that could not be serialized or persisted.
    pub store_failed: i64,
    /// Geofeed files downloaded and stored.
    pub geofeeds: i64,
    /// Seconds of the window the worker was **not parked in the idle poll**.
    ///
    /// Read this as "non-idle wall clock", not "time spent making RDAP
    /// requests": the drain-edge stale sweep, the shutdown release loop and the
    /// heartbeat/claim round-trips all land in here while contributing nothing
    /// to `processed`. So `processed / busy_secs * 60` is a *diluted* rate —
    /// it never overstates what the registry gave you, but in an hour that
    /// contained a long sweep it under-reports the query rate. Cross-check a
    /// suspiciously low figure against the queue depth before reading it as
    /// throttling: a near-empty queue means "nothing to do", not "turned away".
    pub busy_secs: f64,
    /// Seconds the worker spent parked in the idle poll.
    ///
    /// Kept beside [`Self::busy_secs`] so `busy_secs + idle_secs == window` is
    /// checkable from the row alone.
    pub idle_secs: f64,
    /// The sustained rate the worker had configured for this hour.
    pub requests_per_min: i32,
    /// The burst capacity the worker had configured for this hour.
    pub burst: i32,
}

/// A stored hour, as read back by [`recent`].
#[derive(Debug, Clone, FromRow)]
pub struct HourlyMetric {
    /// Start of the UTC hour this row measures.
    pub bucket: DateTime<Utc>,
    /// The RIR this row measures.
    pub registry: Registry,
    /// IP records that reached the query stage.
    pub processed: i64,
    /// RDAP result rows stored.
    pub saved: i64,
    /// Queries answered 404.
    pub not_found: i64,
    /// Items that failed at any stage.
    pub failed: i64,
    /// Failures in the RDAP request itself.
    pub rdap_failed: i64,
    /// RDAP answered a non-storable status.
    pub rdap_status_failed: i64,
    /// Geofeeds that could not be downloaded.
    pub geofeed_failed: i64,
    /// Results that could not be persisted.
    pub store_failed: i64,
    /// Geofeed files downloaded and stored.
    pub geofeeds: i64,
    /// Seconds spent in productive rounds.
    pub busy_secs: f64,
    /// Seconds spent parked idle.
    pub idle_secs: f64,
    /// Configured sustained rate for the hour (`None` if never recorded).
    pub requests_per_min: Option<i32>,
    /// Configured burst capacity for the hour.
    pub burst: Option<i32>,
    /// When this row was last written.
    pub updated_at: DateTime<Utc>,
}

/// Add `delta` into the row for `(bucket, registry)`, creating it if absent.
///
/// The write is additive on every counter and on both time columns, so repeated
/// calls for the same hour accumulate rather than overwrite. The rate columns
/// are *replaced* rather than added: they describe the configuration in force,
/// so the most recent writer wins.
///
/// `bucket` should already be hour-truncated (see the caller's
/// `hour_bucket`); it is stored verbatim, so passing an untruncated timestamp
/// would create a row that never merges with its own hour.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn record(
    db: &Db,
    bucket: DateTime<Utc>,
    registry: Registry,
    delta: &HourlyDelta,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO dequeue_hourly_metrics
             (bucket, registry, processed, saved, not_found, failed,
              rdap_failed, rdap_status_failed, geofeed_failed, store_failed,
              geofeeds, busy_secs, idle_secs, requests_per_min, burst)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
         ON CONFLICT (bucket, registry) DO UPDATE SET
             processed          = dequeue_hourly_metrics.processed + EXCLUDED.processed,
             saved              = dequeue_hourly_metrics.saved + EXCLUDED.saved,
             not_found          = dequeue_hourly_metrics.not_found + EXCLUDED.not_found,
             failed             = dequeue_hourly_metrics.failed + EXCLUDED.failed,
             rdap_failed        = dequeue_hourly_metrics.rdap_failed + EXCLUDED.rdap_failed,
             rdap_status_failed = dequeue_hourly_metrics.rdap_status_failed + EXCLUDED.rdap_status_failed,
             geofeed_failed     = dequeue_hourly_metrics.geofeed_failed + EXCLUDED.geofeed_failed,
             store_failed       = dequeue_hourly_metrics.store_failed + EXCLUDED.store_failed,
             geofeeds           = dequeue_hourly_metrics.geofeeds + EXCLUDED.geofeeds,
             busy_secs          = dequeue_hourly_metrics.busy_secs + EXCLUDED.busy_secs,
             idle_secs          = dequeue_hourly_metrics.idle_secs + EXCLUDED.idle_secs,
             requests_per_min   = EXCLUDED.requests_per_min,
             burst              = EXCLUDED.burst,
             updated_at         = now()",
    )
    .bind(bucket)
    .bind(registry)
    .bind(delta.processed)
    .bind(delta.saved)
    .bind(delta.not_found)
    .bind(delta.failed)
    .bind(delta.rdap_failed)
    .bind(delta.rdap_status_failed)
    .bind(delta.geofeed_failed)
    .bind(delta.store_failed)
    .bind(delta.geofeeds)
    .bind(delta.busy_secs)
    .bind(delta.idle_secs)
    .bind(delta.requests_per_min)
    .bind(delta.burst)
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Delete this registry's hourly rows older than `older_than`; returns how many
/// rows were removed.
///
/// Scoped to one registry on purpose: every worker runs this when it closes an
/// hour, so an unscoped delete would have each of the five workers sweeping the
/// same rows over and over.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn prune(db: &Db, registry: Registry, older_than: Duration) -> Result<u64> {
    let secs = older_than.as_secs_f64();
    let res = sqlx::query(
        "DELETE FROM dequeue_hourly_metrics
         WHERE registry = $1
           AND bucket < now() - make_interval(secs => $2::double precision)",
    )
    .bind(registry)
    .bind(secs)
    .execute(db.pool())
    .await?;
    Ok(res.rows_affected())
}

/// The `hours` most recent hourly rows for `registry`, newest first.
///
/// This is the operator-facing read for the table (the gateway does not read
/// it today); it is not dead code just because no binary calls it yet.
///
/// `hours` is an `i32` rather than an `i64` because the SQL needs
/// `make_interval(hours => ...::int)` — taking the wide type here would mean a
/// silent truncating cast in a public signature. The usable window is ~245,000
/// years, so the narrower type costs nothing.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn recent(db: &Db, registry: Registry, hours: i32) -> Result<Vec<HourlyMetric>> {
    let rows = sqlx::query_as::<_, HourlyMetric>(
        "SELECT bucket, registry, processed, saved, not_found, failed,
                rdap_failed, rdap_status_failed, geofeed_failed, store_failed,
                geofeeds, busy_secs, idle_secs, requests_per_min, burst, updated_at
         FROM dequeue_hourly_metrics
         WHERE registry = $1
           AND bucket >= now() - make_interval(hours => $2::int)
         ORDER BY bucket DESC",
    )
    .bind(registry)
    .bind(hours)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}
