//! Integration tests for the hourly dequeue-rate store, against a real
//! Postgres via `db::testutil`. Run with `cargo test -p db --features testutil`.
//!
//! The store's defining behaviour is that writes are *additive* on
//! `(bucket, registry)` — a worker flushing deltas into the same hour must
//! accumulate rather than overwrite — so most of these tests write twice and
//! assert on the sum. Retention is scoped per registry, which the prune tests
//! check by leaving a second registry's expired row alone.

use std::time::Duration;

use chrono::{DateTime, Utc};
use db::metrics::{self, HourlyDelta};
use db::results::Registry;
use db::testutil::fresh_db;

/// The current UTC hour, truncated by the store's own helper so the test and
/// any real writer agree on the bucket value.
fn current_hour() -> DateTime<Utc> {
    metrics::hour_bucket(Utc::now())
}

/// A delta carrying `processed`/`saved` and nothing else, so a test can vary
/// one counter without spelling out twelve.
fn delta(processed: i64) -> HourlyDelta {
    HourlyDelta {
        processed,
        saved: processed,
        busy_secs: 60.0,
        requests_per_min: 14,
        burst: 2,
        ..Default::default()
    }
}

/// Count every row in the table, regardless of registry or bucket.
async fn total_rows(db: &db::Db) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM dequeue_hourly_metrics")
        .fetch_one(db.pool())
        .await
        .expect("count")
}

#[tokio::test]
async fn record_creates_the_row_then_adds_to_it() {
    // GIVEN an empty table
    let ctx = fresh_db().await;
    let bucket = current_hour();
    // WHEN two deltas are recorded for the same hour and registry
    metrics::record(&ctx.db, bucket, Registry::Arin, &delta(10))
        .await
        .expect("first write");
    metrics::record(&ctx.db, bucket, Registry::Arin, &delta(7))
        .await
        .expect("second write");
    // THEN one row holds the sum, not the last write
    let rows = metrics::recent(&ctx.db, Registry::Arin, 1)
        .await
        .expect("recent");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].bucket, bucket);
    assert_eq!(rows[0].processed, 17);
    assert_eq!(rows[0].saved, 17);
    // AND the time columns accumulated too
    assert_eq!(rows[0].busy_secs, 120.0);
    assert_eq!(rows[0].idle_secs, 0.0);
}

#[tokio::test]
async fn record_accumulates_geofeed_change_counters() {
    // GIVEN an empty table
    let ctx = fresh_db().await;
    let bucket = current_hour();
    // WHEN two deltas carrying the geofeed change counters are recorded
    let first = HourlyDelta {
        geofeeds_new: 2,
        geofeeds_changed: 1,
        geofeeds_cleared: 3,
        geofeeds_unchanged: 4,
        ..delta(0)
    };
    let second = HourlyDelta {
        geofeeds_new: 5,
        geofeeds_changed: 6,
        geofeeds_cleared: 7,
        geofeeds_unchanged: 8,
        ..delta(0)
    };
    metrics::record(&ctx.db, bucket, Registry::Afrinic, &first)
        .await
        .expect("first write");
    metrics::record(&ctx.db, bucket, Registry::Afrinic, &second)
        .await
        .expect("second write");
    // THEN the new counters accumulate additively and read back through `recent`
    let rows = metrics::recent(&ctx.db, Registry::Afrinic, 1)
        .await
        .expect("recent");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].geofeeds_new, 7);
    assert_eq!(rows[0].geofeeds_changed, 7);
    assert_eq!(rows[0].geofeeds_cleared, 10);
    assert_eq!(rows[0].geofeeds_unchanged, 12);
}

#[tokio::test]
async fn record_keeps_registries_in_separate_rows() {
    // GIVEN the same hour written for two registries
    let ctx = fresh_db().await;
    let bucket = current_hour();
    metrics::record(&ctx.db, bucket, Registry::Arin, &delta(10))
        .await
        .expect("arin");
    metrics::record(&ctx.db, bucket, Registry::Apnic, &delta(3))
        .await
        .expect("apnic");
    // THEN each registry has its own row and neither absorbed the other
    assert_eq!(total_rows(&ctx.db).await, 2);
    let arin = metrics::recent(&ctx.db, Registry::Arin, 1)
        .await
        .expect("arin recent");
    let apnic = metrics::recent(&ctx.db, Registry::Apnic, 1)
        .await
        .expect("apnic recent");
    assert_eq!(arin[0].processed, 10);
    assert_eq!(apnic[0].processed, 3);
}

#[tokio::test]
async fn record_replaces_the_rate_columns_but_adds_the_counters() {
    // GIVEN a row written at 14/min
    let ctx = fresh_db().await;
    let bucket = current_hour();
    metrics::record(&ctx.db, bucket, Registry::Ripencc, &delta(10))
        .await
        .expect("first write");
    // WHEN a later write for the same hour carries a different configured rate
    let mut changed = delta(1);
    changed.requests_per_min = 16;
    changed.burst = 3;
    metrics::record(&ctx.db, bucket, Registry::Ripencc, &changed)
        .await
        .expect("second write");
    // THEN the counters added but the rate describes the latest writer
    let row = &metrics::recent(&ctx.db, Registry::Ripencc, 1)
        .await
        .expect("recent")[0];
    assert_eq!(row.processed, 11);
    assert_eq!(row.requests_per_min, Some(16));
    assert_eq!(row.burst, Some(3));
}

#[tokio::test]
async fn prune_removes_expired_rows_for_that_registry_only() {
    // GIVEN an expired hour and a fresh one, for two registries
    let ctx = fresh_db().await;
    let fresh = current_hour();
    let expired = fresh - chrono::Duration::days(8);
    for registry in [Registry::Arin, Registry::Apnic] {
        metrics::record(&ctx.db, expired, registry, &delta(1))
            .await
            .expect("expired row");
        metrics::record(&ctx.db, fresh, registry, &delta(1))
            .await
            .expect("fresh row");
    }
    assert_eq!(total_rows(&ctx.db).await, 4);
    // WHEN arin prunes a 7-day window
    let removed = metrics::prune(&ctx.db, Registry::Arin, Duration::from_secs(7 * 86_400))
        .await
        .expect("prune");
    // THEN exactly arin's expired row went
    assert_eq!(removed, 1);
    let arin = metrics::recent(&ctx.db, Registry::Arin, 24 * 30)
        .await
        .expect("arin recent");
    assert_eq!(arin.len(), 1);
    assert_eq!(arin[0].bucket, fresh);
    // AND apnic still has both of its rows
    assert_eq!(
        metrics::recent(&ctx.db, Registry::Apnic, 24 * 30)
            .await
            .expect("apnic recent")
            .len(),
        2
    );
}

#[tokio::test]
async fn prune_is_idempotent_when_nothing_is_expired() {
    // GIVEN a registry whose only row is fresh
    let ctx = fresh_db().await;
    metrics::record(&ctx.db, current_hour(), Registry::Lacnic, &delta(5))
        .await
        .expect("record");
    // WHEN it prunes a 7-day window twice
    let first = metrics::prune(&ctx.db, Registry::Lacnic, Duration::from_secs(7 * 86_400))
        .await
        .expect("prune 1");
    let second = metrics::prune(&ctx.db, Registry::Lacnic, Duration::from_secs(7 * 86_400))
        .await
        .expect("prune 2");
    // THEN neither removed anything and the row survives
    assert_eq!(first, 0);
    assert_eq!(second, 0);
    assert_eq!(total_rows(&ctx.db).await, 1);
}

#[tokio::test]
async fn recent_returns_newest_first_within_the_window() {
    // GIVEN three consecutive days of rows for one registry
    let ctx = fresh_db().await;
    let today = current_hour();
    for days in 0..=2i64 {
        let bucket = today - chrono::Duration::days(days);
        metrics::record(&ctx.db, bucket, Registry::Afrinic, &delta(days + 1))
            .await
            .expect("record");
    }
    // WHEN asking for the last 24 hours
    let day = metrics::recent(&ctx.db, Registry::Afrinic, 24)
        .await
        .expect("recent");
    // THEN only today's row is inside the window
    assert_eq!(day.len(), 1);
    assert_eq!(day[0].bucket, today);
    // AND a 3-day window returns all three, newest first
    let all = metrics::recent(&ctx.db, Registry::Afrinic, 24 * 3)
        .await
        .expect("recent");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].bucket, today);
    assert_eq!(all[2].bucket, today - chrono::Duration::days(2));
}

#[tokio::test]
async fn recent_is_empty_for_a_registry_with_no_rows() {
    // GIVEN a registry that was never written
    let ctx = fresh_db().await;
    metrics::record(&ctx.db, current_hour(), Registry::Arin, &delta(1))
        .await
        .expect("record other registry");
    // WHEN asking about the untouched one
    let rows = metrics::recent(&ctx.db, Registry::Lacnic, 24 * 30)
        .await
        .expect("recent");
    // THEN nothing comes back
    assert!(rows.is_empty());
}
