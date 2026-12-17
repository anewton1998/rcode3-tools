//! Hourly dequeue-rate store (the `dequeue_hourly_metrics` table).
//!
//! Commentary: `crates/db/src/README.md#metrics`.
//! Schema rationale: `crates/db/migrations/README.md#dequeue_hourly_metrics`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::FromRow;

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// Truncate a UTC instant to the exact start of its hour.
///
/// Writers pass their bucket through this so every row for an hour is
/// byte-identical and merges into one upsert target. See the README for why
/// sub-second precision is dropped and why the epoch remainder is used.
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
    /// Geofeed entry sets first stored during this window.
    pub geofeeds_new: i64,
    /// Existing non-empty geofeed entry sets replaced by a different set.
    pub geofeeds_changed: i64,
    /// Existing non-empty geofeed entry sets replaced by an empty set.
    pub geofeeds_cleared: i64,
    /// Geofeed entry sets whose hash matched the stored hash.
    pub geofeeds_unchanged: i64,
    /// Seconds of the window the worker was **not parked in the idle poll**.
    ///
    /// Read as "non-idle wall clock", not "time making RDAP requests" — so
    /// `processed / busy_secs * 60` is a diluted rate. See the README for how
    /// to read it against `requests_per_min` and queue depth.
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
    /// Geofeed entry sets first stored during the hour.
    pub geofeeds_new: i64,
    /// Existing non-empty geofeed entry sets replaced by a different set.
    pub geofeeds_changed: i64,
    /// Existing non-empty geofeed entry sets replaced by an empty set.
    pub geofeeds_cleared: i64,
    /// Geofeed entry sets whose hash matched the stored hash.
    pub geofeeds_unchanged: i64,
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
/// The write is additive on every counter and both time columns, so repeated
/// calls for the same hour accumulate rather than overwrite. The rate columns
/// are *replaced* rather than added: they describe the configuration in force,
/// so the most recent writer wins. `bucket` should already be hour-truncated
/// (see [`hour_bucket`]).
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
              geofeeds, geofeeds_new, geofeeds_changed, geofeeds_cleared,
              geofeeds_unchanged, busy_secs, idle_secs, requests_per_min, burst)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                 $11, $12, $13, $14, $15, $16, $17, $18, $19)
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
             geofeeds_new       = dequeue_hourly_metrics.geofeeds_new + EXCLUDED.geofeeds_new,
             geofeeds_changed   = dequeue_hourly_metrics.geofeeds_changed + EXCLUDED.geofeeds_changed,
             geofeeds_cleared   = dequeue_hourly_metrics.geofeeds_cleared + EXCLUDED.geofeeds_cleared,
             geofeeds_unchanged = dequeue_hourly_metrics.geofeeds_unchanged + EXCLUDED.geofeeds_unchanged,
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
    .bind(delta.geofeeds_new)
    .bind(delta.geofeeds_changed)
    .bind(delta.geofeeds_cleared)
    .bind(delta.geofeeds_unchanged)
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
/// hour, so an unscoped delete would have each worker sweep the same rows over
/// and over.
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
/// The operator-facing read for the table. `hours` is an `i32` rather than an
/// `i64` because the SQL needs `make_interval(hours => ...::int)` — see the
/// README for why that costs nothing.
pub async fn recent(db: &Db, registry: Registry, hours: i32) -> Result<Vec<HourlyMetric>> {
    let rows = sqlx::query_as::<_, HourlyMetric>(
        "SELECT bucket, registry, processed, saved, not_found, failed,
                rdap_failed, rdap_status_failed, geofeed_failed, store_failed,
                geofeeds, geofeeds_new, geofeeds_changed, geofeeds_cleared,
                geofeeds_unchanged, busy_secs, idle_secs, requests_per_min, burst,
                updated_at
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
