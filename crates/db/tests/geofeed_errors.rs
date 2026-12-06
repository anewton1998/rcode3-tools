//! Integration tests for the geofeed problem store (`geofeed_errors`),
//! against a real Postgres via `db::testutil`. Run with
//! `cargo test -p db --features testutil`.
//!
//! The store's two jobs are pinned here: the replace-per-address write
//! semantics (latest verdict wins, empty clears) and the containment read
//! (`query_start <= $1 AND query_end >= $1`), including the cross-family
//! and fallback-range edges. The purge helpers are exercised against the
//! real delegation table.

use std::net::IpAddr;

use chrono::NaiveDate;
use db::geofeed_errors::{self, GeofeedErrorKind, GeofeedErrorSeverity, NewGeofeedError};
use db::nro::{self, NewIpNetwork};
use db::results::Registry;
use db::testutil::{TestDb, fresh_db};

/// A minimal parse-level problem row with the given code.
fn problem(code: &str) -> NewGeofeedError {
    NewGeofeedError {
        href: "https://example.com/geo.csv".into(),
        kind: GeofeedErrorKind::Parse,
        severity: GeofeedErrorSeverity::Error,
        code: code.into(),
        line_number: Some(3),
        field: Some("alpha2code".into()),
        value: Some("XYZ".into()),
        detail: format!("synthetic {code} problem"),
    }
}

/// Replace `addr`'s errors under `registry` with `errors`, in a committed
/// transaction. `range` is the RDAP query network (None = fall back to the
/// queried address).
async fn store(
    ctx: &TestDb,
    addr: IpAddr,
    registry: Registry,
    range: Option<(IpAddr, IpAddr)>,
    errors: &[NewGeofeedError],
) -> u64 {
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let n = geofeed_errors::replace_errors_tx(&mut tx, addr, registry, Some(42), range, errors)
        .await
        .expect("replace errors");
    tx.commit().await.expect("commit");
    n
}

/// A `range` pair from two address literals.
fn range(start: &str, end: &str) -> (IpAddr, IpAddr) {
    (start.parse().unwrap(), end.parse().unwrap())
}

/// Seed one delegation row for `registry` covering `network`.
async fn delegate(db: &db::Db, registry: Registry, network: &str) {
    let mut tx = db.pool().begin().await.expect("begin");
    nro::upsert_ip_networks_tx(
        &mut tx,
        &[NewIpNetwork {
            registry,
            reg_id: Some("ORG-1".into()),
            network: network.parse().expect("network parses"),
            cc: Some("US".into()),
            status: "assigned".into(),
            record_date: NaiveDate::from_ymd_opt(2020, 1, 2),
            record_count: Some(256),
            snapshot_serial: Some("775178".into()),
        }],
    )
    .await
    .expect("upsert delegation");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn replace_round_trips_every_field() {
    // GIVEN a parse problem stored under a query network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    let mut p = problem("field_invalid");
    p.severity = GeofeedErrorSeverity::Warning;
    // WHEN stored and read back by containment
    let inserted = store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[p],
    )
    .await;
    let rows = geofeed_errors::find_containing(&ctx.db, "192.0.2.10".parse().unwrap())
        .await
        .expect("find");
    // THEN one row came back with every field preserved
    assert_eq!(inserted, 1);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.rdap_result_address, addr);
    assert_eq!(row.registry, Registry::Arin);
    assert_eq!(row.job_id, Some(42));
    assert_eq!(row.query_start.to_string(), "192.0.2.0");
    assert_eq!(row.query_end.to_string(), "192.0.2.255");
    assert_eq!(row.href, "https://example.com/geo.csv");
    assert_eq!(row.kind, GeofeedErrorKind::Parse);
    assert_eq!(row.severity, GeofeedErrorSeverity::Warning);
    assert_eq!(row.code, "field_invalid");
    assert_eq!(row.line_number, Some(3));
    assert_eq!(row.field.as_deref(), Some("alpha2code"));
    assert_eq!(row.value.as_deref(), Some("XYZ"));
    assert_eq!(row.detail, "synthetic field_invalid problem");
}

#[tokio::test]
async fn replace_clears_previous_rows() {
    // GIVEN an address with two stored problems
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("field_invalid"), problem("not_utf8")],
    )
    .await;
    // WHEN the address is replaced with a single different problem
    store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("http_status")],
    )
    .await;
    // THEN only the new set remains
    let rows = geofeed_errors::find_containing(&ctx.db, addr)
        .await
        .expect("find");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].code, "http_status");
}

#[tokio::test]
async fn empty_replace_clears_all_rows() {
    // GIVEN an address with stored problems
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("field_invalid")],
    )
    .await;
    // WHEN replaced with the empty set (a clean re-run)
    let n = store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[],
    )
    .await;
    // THEN nothing was inserted and the old rows are gone
    assert_eq!(n, 0);
    assert_eq!(
        geofeed_errors::count_for_result(&ctx.db, addr)
            .await
            .expect("count"),
        0
    );
}

#[tokio::test]
async fn containment_matches_anywhere_in_the_query_network() {
    // GIVEN errors recorded under a /24 query network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("http_status")],
    )
    .await;
    // WHEN looking up the boundary addresses and an interior one
    let start = geofeed_errors::find_containing(&ctx.db, "192.0.2.0".parse().unwrap())
        .await
        .expect("find start");
    let interior = geofeed_errors::find_containing(&ctx.db, "192.0.2.137".parse().unwrap())
        .await
        .expect("find interior");
    let end = geofeed_errors::find_containing(&ctx.db, "192.0.2.255".parse().unwrap())
        .await
        .expect("find end");
    // THEN each finds the row — the lookup is containment of the queried
    // IP in the RDAP query network, not equality with the queried address
    assert_eq!(start.len(), 1);
    assert_eq!(interior.len(), 1);
    assert_eq!(end.len(), 1);
}

#[tokio::test]
async fn containment_misses_outside_the_query_network() {
    // GIVEN errors recorded under a /24 query network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("http_status")],
    )
    .await;
    // WHEN looking up addresses just outside the range
    let below = geofeed_errors::find_containing(&ctx.db, "192.0.1.255".parse().unwrap())
        .await
        .expect("find below");
    let above = geofeed_errors::find_containing(&ctx.db, "192.0.3.0".parse().unwrap())
        .await
        .expect("find above");
    // THEN neither finds anything
    assert!(below.is_empty());
    assert!(above.is_empty());
}

#[tokio::test]
async fn cross_family_queries_never_match() {
    // GIVEN a v4-keyed error and a v6-keyed error
    let ctx = fresh_db().await;
    store(
        &ctx,
        "192.0.2.10".parse().unwrap(),
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("http_status")],
    )
    .await;
    store(
        &ctx,
        "2001:db8::10".parse().unwrap(),
        Registry::Arin,
        Some(range("2001:db8::", "2001:db8::ff")),
        &[problem("not_utf8")],
    )
    .await;
    // WHEN each family is queried
    let v4 = geofeed_errors::find_containing(&ctx.db, "192.0.2.5".parse().unwrap())
        .await
        .expect("find v4");
    let v6 = geofeed_errors::find_containing(&ctx.db, "2001:db8::5".parse().unwrap())
        .await
        .expect("find v6");
    // THEN each query finds only its own family's row — the same-family
    // ordered invariant on the stored pairs makes the two-sided comparison
    // discard every cross-family pair
    assert_eq!(v4.len(), 1);
    assert_eq!(v4[0].code, "http_status");
    assert_eq!(v6.len(), 1);
    assert_eq!(v6[0].code, "not_utf8");
}

#[tokio::test]
async fn absent_query_range_degenerates_to_the_address() {
    // GIVEN an error recorded with no determinable query network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store(
        &ctx,
        addr,
        Registry::Arin,
        None,
        &[problem("no_valid_entries")],
    )
    .await;
    // WHEN the exact address is queried, and a different address in the
    // "intended" /24 is queried
    let exact = geofeed_errors::find_containing(&ctx.db, addr)
        .await
        .expect("find exact");
    let other = geofeed_errors::find_containing(&ctx.db, "192.0.2.11".parse().unwrap())
        .await
        .expect("find other");
    // THEN only the exact address matches: the fallback range is the
    // one-address range of the queried IP
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].query_start.to_string(), "192.0.2.10");
    assert_eq!(exact[0].query_end.to_string(), "192.0.2.10");
    assert!(other.is_empty());
}

#[tokio::test]
async fn stale_errors_are_counted_and_deleted() {
    // GIVEN one error whose address is still delegated and one whose
    // delegation is gone
    let ctx = fresh_db().await;
    let covered: IpAddr = "192.0.2.10".parse().unwrap();
    let uncovered: IpAddr = "198.51.100.10".parse().unwrap();
    delegate(&ctx.db, Registry::Arin, "192.0.2.0/24").await;
    store(
        &ctx,
        covered,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("http_status")],
    )
    .await;
    store(
        &ctx,
        uncovered,
        Registry::Arin,
        Some(range("198.51.100.0", "198.51.100.255")),
        &[problem("field_invalid"), problem("not_utf8")],
    )
    .await;
    // WHEN the stale set is counted and deleted in a transaction
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let stale = geofeed_errors::count_stale_errors_tx(&mut tx, Registry::Arin)
        .await
        .expect("count stale");
    let deleted = geofeed_errors::delete_stale_errors_tx(&mut tx, Registry::Arin, 10)
        .await
        .expect("delete stale");
    tx.commit().await.expect("commit");
    // THEN exactly the two undeligated rows are stale, and the delete
    // removes them and only them
    assert_eq!(stale, 2);
    assert_eq!(deleted, 2);
    assert_eq!(
        geofeed_errors::count_for_result(&ctx.db, covered)
            .await
            .expect("count covered"),
        1
    );
    assert_eq!(
        geofeed_errors::count_for_result(&ctx.db, uncovered)
            .await
            .expect("count uncovered"),
        0
    );
}

#[tokio::test]
async fn registry_mismatch_makes_the_error_stale() {
    // GIVEN an error recorded under arin whose address is delegated only
    // to ripe (a re-delegation)
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    delegate(&ctx.db, Registry::Ripencc, "192.0.2.0/24").await;
    store(
        &ctx,
        addr,
        Registry::Arin,
        Some(range("192.0.2.0", "192.0.2.255")),
        &[problem("http_status")],
    )
    .await;
    // WHEN arin's stale set is counted
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let stale = geofeed_errors::count_stale_errors_tx(&mut tx, Registry::Arin)
        .await
        .expect("count stale");
    tx.rollback().await.expect("rollback");
    // THEN the row is stale despite the address being delegated — the
    // registry arm of the predicate is what catches the re-delegation
    assert_eq!(stale, 1);
}

#[tokio::test]
async fn orphan_errors_are_swept_without_any_result_row() {
    // GIVEN an error with no `rdap_results` row beside it (the shape a
    // fetch failure leaves) whose address is undeligated
    let ctx = fresh_db().await;
    let orphan: IpAddr = "203.0.113.7".parse().unwrap();
    delegate(&ctx.db, Registry::Arin, "192.0.2.0/24").await;
    store(
        &ctx,
        orphan,
        Registry::Arin,
        Some(range("203.0.113.0", "203.0.113.255")),
        &[problem("transport")],
    )
    .await;
    // WHEN the stale errors are deleted
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let deleted = geofeed_errors::delete_stale_errors_tx(&mut tx, Registry::Arin, 10)
        .await
        .expect("delete stale");
    tx.commit().await.expect("commit");
    // THEN the orphan went — no result row was needed for the purge to
    // reach it
    assert_eq!(deleted, 1);
    assert_eq!(
        geofeed_errors::count_for_result(&ctx.db, orphan)
            .await
            .expect("count"),
        0
    );
}
