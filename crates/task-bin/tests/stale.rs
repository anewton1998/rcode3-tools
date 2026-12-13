//! Integration tests for the guarded stale-result sweep (`task_bin::stale`)
//! against a real Postgres via `db::testutil`. Run with
//! `cargo test -p task-bin --features db/testutil` (Docker).
//!
//! The pure logic (tolerance math, report aggregation, detail JSON) is unit
//! tested in the module itself; what is exercised here is the part that can
//! only be checked against the real delegation table: the three guards, the
//! dry-run count path, and the batched delete actually emptying the store.

use std::net::IpAddr;

use chrono::NaiveDate;
use db::geofeed::{self, GeofeedClaim, NewGeofeedEntry};
use db::nro::{self, NewIpNetwork};
use db::results::{self, Registry};
use task_bin::stale::{self, SweepConfig, SweepOutcome, SweepSkipReason};

/// A minimal delegated network row for `registry` covering `network`.
fn delegated(registry: Registry, network: &str) -> NewIpNetwork {
    NewIpNetwork {
        registry,
        reg_id: Some("ORG-1".into()),
        network: network.parse().expect("network parses"),
        cc: Some("US".into()),
        status: "assigned".into(),
        record_date: NaiveDate::from_ymd_opt(2020, 1, 2),
        record_count: Some(256),
        snapshot_serial: Some("775178".into()),
    }
}

/// Store a minimal RDAP result row for `addr` under `registry`.
async fn store_result(db: &db::Db, addr: IpAddr, registry: Registry) {
    results::upsert_rdap_result(db, addr, registry, None, None, "{}", None, None, None, None)
        .await
        .expect("upsert result");
}

/// Insert delegation rows in their own transaction (a snapshot load).
async fn delegate(db: &db::Db, nets: &[NewIpNetwork]) {
    let mut tx = db.pool().begin().await.expect("begin");
    nro::upsert_ip_networks_tx(&mut tx, nets)
        .await
        .expect("upsert networks");
    tx.commit().await.expect("commit");
}

/// Attach `n` geofeed entry rows to the result for `addr`.
async fn attach_entries(db: &db::Db, addr: IpAddr, n: u64) {
    let mut tx = db.pool().begin().await.expect("begin");
    let entries: Vec<NewGeofeedEntry> = (0..n)
        .map(|i| NewGeofeedEntry {
            prefix: format!("203.0.113.{i}/32").parse().unwrap(),
            claim: GeofeedClaim::Contained,
            sig_claim: GeofeedClaim::NotApplicable,
            alpha2code: Some("US".into()),
            region: None,
            city: None,
            postal_code: None,
            line_number: i as i64 + 1,
            repaired: false,
        })
        .collect();
    geofeed::replace_entries(&mut tx, addr, &entries)
        .await
        .expect("replace entries");
    tx.commit().await.expect("commit");
}

/// Count every remaining `geofeed_entries` row.
async fn total_entries(db: &db::Db) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM geofeed_entries")
        .fetch_one(db.pool())
        .await
        .expect("count entries")
}

/// The single executed outcome a one-registry sweep must produce, as
/// `(results, entries_cascaded, geofeed_errors, rdap_errors)`.
fn only_executed(report: &stale::SweepReport) -> (u64, u64, u64, u64) {
    assert_eq!(report.sweeps.len(), 1, "one registry swept");
    match report.sweeps[0].outcome {
        SweepOutcome::Executed {
            results_deleted,
            entries_cascaded,
            geofeed_errors_deleted,
            rdap_errors_deleted,
        } => (
            results_deleted,
            entries_cascaded,
            geofeed_errors_deleted,
            rdap_errors_deleted,
        ),
        SweepOutcome::Skipped(reason) => panic!("expected an executed sweep, skipped: {reason:?}"),
    }
}

#[tokio::test]
async fn an_empty_delegation_table_skips_every_registry() {
    // GIVEN stored results and an entirely empty delegation table
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "192.0.2.10".parse().unwrap(), Registry::Arin).await;
    store_result(&ctx.db, "198.51.100.10".parse().unwrap(), Registry::Ripencc).await;
    // WHEN sweeping every registry
    let report =
        stale::sweep_registries(&ctx.db, &results::all_registries(), &SweepConfig::default())
            .await
            .expect("sweep");
    // THEN every registry stands down on the global guard, and nothing went
    let expected: Vec<&str> = report
        .sweeps
        .iter()
        .map(|s| match s.outcome {
            SweepOutcome::Skipped(reason) => reason.as_str(),
            SweepOutcome::Executed { .. } => "executed",
        })
        .collect();
    assert_eq!(expected, vec!["no_delegations"; 5]);
    assert_eq!(report.results_deleted(), 0);
    assert!(
        results::get_rdap_result(&ctx.db, "192.0.2.10".parse().unwrap())
            .await
            .unwrap()
            .is_some(),
        "the guard must delete nothing"
    );
}

#[tokio::test]
async fn a_registry_absent_from_the_snapshot_skips() {
    // GIVEN arin is delegated and ripe's results exist, but ripe has no
    // delegation rows at all (a snapshot missing this RIR)
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.10".parse().unwrap(), Registry::Ripencc).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    // WHEN sweeping only ripe
    let report = stale::sweep_registries(&ctx.db, &[Registry::Ripencc], &SweepConfig::default())
        .await
        .expect("sweep");
    // THEN it stands down rather than deleting its whole result set
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Skipped(SweepSkipReason::RegistryNotDelegated)
    );
    assert!(
        results::get_rdap_result(&ctx.db, "198.51.100.10".parse().unwrap())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_stale_share_above_tolerance_skips() {
    // GIVEN a registry whose every stored row is stale (1.0 > 0.05)
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "192.0.2.10".parse().unwrap(), Registry::Arin).await;
    store_result(&ctx.db, "192.0.3.10".parse().unwrap(), Registry::Arin).await;
    // AND the registry is delegated (so the per-registry guard passes)
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.4.0/24")]).await;
    // WHEN sweeping with the default 5% tolerance
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");
    // THEN the volume guard stands the sweep down
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Skipped(SweepSkipReason::VolumeTolerance)
    );
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn a_stale_share_within_tolerance_is_deleted() {
    // GIVEN 100 stored arin rows, one of them stale (1% < 5%)
    let ctx = db::testutil::fresh_db().await;
    for i in 0..99u8 {
        let addr: IpAddr = format!("192.0.2.{i}").parse().unwrap();
        store_result(&ctx.db, addr, Registry::Arin).await;
    }
    let stale_addr: IpAddr = "192.0.3.10".parse().unwrap();
    store_result(&ctx.db, stale_addr, Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    // WHEN sweeping with the default tolerance
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");
    // THEN only the uncovered row is deleted
    assert_eq!(only_executed(&report), (1, 0, 0, 0));
    assert!(
        results::get_rdap_result(&ctx.db, stale_addr)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        results::count_results_for_registry(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        99
    );
}

#[tokio::test]
async fn dry_run_counts_without_deleting() {
    // GIVEN a stale result carrying two geofeed entries
    let ctx = db::testutil::fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store_result(&ctx.db, addr, Registry::Arin).await;
    attach_entries(&ctx.db, addr, 2).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.4.0/24")]).await;
    // AND the volume guard widened to 1.0 so this small fixture exercises
    // the dry-run count path rather than the guard (tested separately above)
    let config = SweepConfig {
        dry_run: true,
        max_delete_ratio: 1.0,
        ..SweepConfig::default()
    };
    // WHEN sweeping in dry-run
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &config)
        .await
        .expect("sweep");
    // THEN the report says what *would* go, and nothing actually did
    assert_eq!(only_executed(&report), (1, 2, 0, 0));
    assert!(
        results::get_rdap_result(&ctx.db, addr)
            .await
            .unwrap()
            .is_some(),
        "dry-run must not delete"
    );
    assert_eq!(total_entries(&ctx.db).await, 2);
}

#[tokio::test]
async fn a_real_sweep_drains_results_and_cascades_entries() {
    // GIVEN three stale results, two of them carrying geofeed entries
    let ctx = db::testutil::fresh_db().await;
    let a: IpAddr = "192.0.2.10".parse().unwrap();
    let b: IpAddr = "192.0.2.11".parse().unwrap();
    let c: IpAddr = "192.0.2.12".parse().unwrap();
    for addr in [a, b, c] {
        store_result(&ctx.db, addr, Registry::Arin).await;
    }
    attach_entries(&ctx.db, a, 4).await;
    attach_entries(&ctx.db, b, 1).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.4.0/24")]).await;
    // AND a small batch so the delete must loop, with the volume guard
    // widened so this all-stale fixture exercises the delete path
    let config = SweepConfig {
        batch_size: 1,
        max_delete_ratio: 1.0,
        ..SweepConfig::default()
    };
    // WHEN sweeping for real
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &config)
        .await
        .expect("sweep");
    // THEN all three results went, with all five entries cascaded
    assert_eq!(only_executed(&report), (3, 5, 0, 0));
    assert_eq!(total_entries(&ctx.db).await, 0);
    assert_eq!(
        results::count_results_for_registry(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn a_held_purge_lock_makes_the_sweep_stand_down() {
    // GIVEN another purge holds the advisory lock (a separate connection's
    // transaction, exactly as a concurrent `geofeed-purge` would)
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "192.0.2.10".parse().unwrap(), Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.4.0/24")]).await;

    let mut blocker = ctx.db.pool().begin().await.expect("begin blocker");
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(results::STALE_PURGE_ADVISORY_KEY)
        .fetch_one(&mut *blocker)
        .await
        .expect("blocker takes the lock");
    assert!(got, "the blocker should get the uncontended lock");

    // WHEN a sweep runs against the locked purge
    let report = stale::sweep_registries(
        &ctx.db,
        &[Registry::Arin],
        &SweepConfig {
            max_delete_ratio: 1.0,
            ..SweepConfig::default()
        },
    )
    .await
    .expect("sweep");

    // THEN it stands down on the lock rather than waiting, and nothing went
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Skipped(SweepSkipReason::LockHeld)
    );
    assert!(
        results::get_rdap_result(&ctx.db, "192.0.2.10".parse().unwrap())
            .await
            .unwrap()
            .is_some(),
        "a contended sweep must delete nothing"
    );

    // AND once the blocker releases, the same sweep proceeds normally
    blocker.rollback().await.expect("release blocker");
    let report = stale::sweep_registries(
        &ctx.db,
        &[Registry::Arin],
        &SweepConfig {
            max_delete_ratio: 1.0,
            ..SweepConfig::default()
        },
    )
    .await
    .expect("second sweep");
    assert_eq!(only_executed(&report), (1, 0, 0, 0));
}

#[tokio::test]
async fn a_sweep_with_nothing_stale_reports_an_executed_noop() {
    // GIVEN a fully-delegated registry with nothing stale
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "192.0.2.10".parse().unwrap(), Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    // WHEN sweeping
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");
    // THEN it reports an executed no-op, not a skip
    assert_eq!(only_executed(&report), (0, 0, 0, 0));
}

#[tokio::test]
async fn a_multi_registry_sweep_keeps_registries_independent() {
    // GIVEN arin is clean and ripe has one stale row (within tolerance)
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "192.0.2.10".parse().unwrap(), Registry::Arin).await;
    let ripe_stale: IpAddr = "198.51.100.10".parse().unwrap();
    store_result(&ctx.db, ripe_stale, Registry::Ripencc).await;
    store_result(&ctx.db, "198.51.101.10".parse().unwrap(), Registry::Ripencc).await;
    delegate(
        &ctx.db,
        &[
            delegated(Registry::Arin, "192.0.2.0/24"),
            delegated(Registry::Ripencc, "198.51.101.0/24"),
        ],
    )
    .await;
    // WHEN both registries are swept in one pass (guard widened: the ripe
    // side is half-stale by design, and the guard is tested separately)
    let config = SweepConfig {
        max_delete_ratio: 1.0,
        ..SweepConfig::default()
    };
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin, Registry::Ripencc], &config)
        .await
        .expect("sweep");
    // THEN arin is a no-op and ripe loses only its uncovered row
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Executed {
            results_deleted: 0,
            entries_cascaded: 0,
            geofeed_errors_deleted: 0,
            rdap_errors_deleted: 0
        }
    );
    assert_eq!(
        report.sweeps[1].outcome,
        SweepOutcome::Executed {
            results_deleted: 1,
            entries_cascaded: 0,
            geofeed_errors_deleted: 0,
            rdap_errors_deleted: 0
        }
    );
    assert!(
        results::get_rdap_result(&ctx.db, ripe_stale)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(report.results_deleted(), 1);
}

// --- geofeed_errors sweep ---------------------------------------------
//
// The error table has no FK to cascade from (a fetch failure records an
// error without ever storing a result), so the sweep retires error rows
// on their own staleness predicate. What is pinned here is that the same
// sweep pass removes them alongside the results — including orphans with
// no result row at all — and reports the count.

/// Attach `n` geofeed error rows to `addr` under `registry`.
async fn attach_errors(db: &db::Db, addr: IpAddr, registry: Registry, n: u64) {
    let mut tx = db.pool().begin().await.expect("begin");
    let errors: Vec<db::geofeed_errors::NewGeofeedError> = (0..n)
        .map(|i| db::geofeed_errors::NewGeofeedError {
            href: format!("https://example.com/geo{i}.csv"),
            kind: db::geofeed_errors::GeofeedErrorKind::Fetch,
            severity: db::geofeed_errors::GeofeedErrorSeverity::Error,
            code: "transport".into(),
            line_number: None,
            field: None,
            value: None,
            detail: "synthetic fetch failure".into(),
        })
        .collect();
    db::geofeed_errors::replace_errors_tx(&mut tx, addr, registry, None, None, &errors)
        .await
        .expect("replace errors");
    tx.commit().await.expect("commit");
}

/// Count every remaining `geofeed_errors` row.
async fn total_errors(db: &db::Db) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM geofeed_errors")
        .fetch_one(db.pool())
        .await
        .expect("count errors")
}

/// Attach `n` `rdap_errors` rows to `addr` under `registry` (a synthetic
/// RDAP-query failure set, keyed to a degenerate one-address range).
async fn attach_rdap_errors(db: &db::Db, addr: IpAddr, registry: Registry, n: u64) {
    let errors: Vec<db::rdap_errors::NewRdapError> = (0..n)
        .map(|i| db::rdap_errors::NewRdapError {
            kind: db::rdap_errors::RdapErrorKind::Transport,
            severity: db::rdap_errors::RdapErrorSeverity::Error,
            code: "transport".into(),
            detail: format!("synthetic rdap query failure {i}"),
        })
        .collect();
    db::rdap_errors::replace_errors(db, addr, registry, None, None, &errors)
        .await
        .expect("replace rdap errors");
}

/// Count every remaining `rdap_errors` row.
async fn total_rdap_errors(db: &db::Db) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM rdap_errors")
        .fetch_one(db.pool())
        .await
        .expect("count rdap errors")
}

#[tokio::test]
async fn the_sweep_retires_errors_with_their_addresses() {
    // GIVEN a covered result and a stale result, each with errors, plus an
    // orphan fetch-failure error whose address has no result row at all
    let ctx = db::testutil::fresh_db().await;
    let covered: IpAddr = "192.0.2.10".parse().unwrap();
    let stale_addr: IpAddr = "192.0.2.200".parse().unwrap();
    let orphan: IpAddr = "203.0.113.7".parse().unwrap();
    store_result(&ctx.db, covered, Registry::Arin).await;
    store_result(&ctx.db, stale_addr, Registry::Arin).await;
    // The /25 covers .10 but not .200; 203.0.113.0/24 is not delegated.
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/25")]).await;
    attach_errors(&ctx.db, covered, Registry::Arin, 1).await;
    attach_errors(&ctx.db, stale_addr, Registry::Arin, 2).await;
    attach_errors(&ctx.db, orphan, Registry::Arin, 1).await;
    // WHEN sweeping with a tolerant guard
    let config = SweepConfig {
        max_delete_ratio: 1.0,
        ..SweepConfig::default()
    };
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &config)
        .await
        .expect("sweep");
    // THEN the stale result goes, and with it its two errors plus the
    // orphan — three error rows retired, the covered one left alone
    assert_eq!(only_executed(&report), (1, 0, 3, 0));
    assert_eq!(total_errors(&ctx.db).await, 1);
}

#[tokio::test]
async fn the_sweep_deletes_orphan_errors_even_when_no_results_are_stale() {
    // GIVEN a fully-delegated result set (nothing stale) but one orphan
    // error whose address is undeligated
    let ctx = db::testutil::fresh_db().await;
    let covered: IpAddr = "192.0.2.10".parse().unwrap();
    let orphan: IpAddr = "203.0.113.7".parse().unwrap();
    store_result(&ctx.db, covered, Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    attach_errors(&ctx.db, orphan, Registry::Arin, 2).await;
    // AND the volume guard widened so this small fixture (2 stale errors
    // of 3 total rows) exercises the orphan-purge path rather than the
    // guard (the guard's coverage of errors is tested separately below)
    let config = SweepConfig {
        max_delete_ratio: 1.0,
        ..SweepConfig::default()
    };
    // WHEN sweeping
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &config)
        .await
        .expect("sweep");
    // THEN no results went but both orphan errors did — the old
    // `stale == 0` early return would have skipped them
    assert_eq!(only_executed(&report), (0, 0, 2, 0));
    assert_eq!(total_errors(&ctx.db).await, 0);
}

#[tokio::test]
async fn the_volume_guard_covers_stale_errors() {
    // GIVEN a clean result set (nothing stale) but a stale orphan error
    // whose share of the registry's total rows exceeds the default 5%
    // tolerance — the shape the results-only guard is blind to
    let ctx = db::testutil::fresh_db().await;
    let covered: IpAddr = "192.0.2.10".parse().unwrap();
    let orphan: IpAddr = "203.0.113.7".parse().unwrap();
    store_result(&ctx.db, covered, Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    // 1 clean result + 1 stale error = 1/2 = 50% stale, far over 5%.
    attach_errors(&ctx.db, orphan, Registry::Arin, 1).await;
    // WHEN sweeping with the default tolerance
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");
    // THEN the guard trips on the error share and the whole sweep stands
    // down — the orphan error survives rather than being wiped by what
    // looks like a truncated load
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Skipped(SweepSkipReason::VolumeTolerance)
    );
    assert_eq!(
        total_errors(&ctx.db).await,
        1,
        "the guard left the error in place"
    );
}

#[tokio::test]
async fn the_sweep_retires_rdap_errors_with_their_addresses() {
    // GIVEN a covered result and a stale result, each with RDAP-query
    // errors, plus an orphan RDAP-query-failure error whose address has
    // no result row at all
    let ctx = db::testutil::fresh_db().await;
    let covered: IpAddr = "192.0.2.10".parse().unwrap();
    let stale_addr: IpAddr = "192.0.2.200".parse().unwrap();
    let orphan: IpAddr = "203.0.113.7".parse().unwrap();
    store_result(&ctx.db, covered, Registry::Arin).await;
    store_result(&ctx.db, stale_addr, Registry::Arin).await;
    // The /25 covers .10 but not .200; 203.0.113.0/24 is not delegated.
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/25")]).await;
    attach_rdap_errors(&ctx.db, covered, Registry::Arin, 1).await;
    attach_rdap_errors(&ctx.db, stale_addr, Registry::Arin, 2).await;
    attach_rdap_errors(&ctx.db, orphan, Registry::Arin, 1).await;
    // WHEN sweeping with a tolerant guard
    let config = SweepConfig {
        max_delete_ratio: 1.0,
        ..SweepConfig::default()
    };
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &config)
        .await
        .expect("sweep");
    // THEN the stale result goes, and with it its two RDAP errors plus
    // the orphan — three rdap_errors rows retired, the covered one left
    assert_eq!(only_executed(&report), (1, 0, 0, 3));
    assert_eq!(total_rdap_errors(&ctx.db).await, 1);
}

#[tokio::test]
async fn the_sweep_deletes_orphan_rdap_errors_even_when_no_results_are_stale() {
    // GIVEN a fully-delegated result set (nothing stale) but one orphan
    // RDAP-query error whose address is undeligated
    let ctx = db::testutil::fresh_db().await;
    let covered: IpAddr = "192.0.2.10".parse().unwrap();
    let orphan: IpAddr = "203.0.113.7".parse().unwrap();
    store_result(&ctx.db, covered, Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    attach_rdap_errors(&ctx.db, orphan, Registry::Arin, 2).await;
    // AND the volume guard widened so this small fixture exercises the
    // orphan-purge path rather than the guard
    let config = SweepConfig {
        max_delete_ratio: 1.0,
        ..SweepConfig::default()
    };
    // WHEN sweeping
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &config)
        .await
        .expect("sweep");
    // THEN no results went but both orphan RDAP errors did
    assert_eq!(only_executed(&report), (0, 0, 0, 2));
    assert_eq!(total_rdap_errors(&ctx.db).await, 0);
}

#[tokio::test]
async fn the_volume_guard_covers_stale_rdap_errors() {
    // GIVEN a clean result set (nothing stale) but a stale orphan
    // RDAP-query error whose share of the registry's total rows exceeds
    // the default 5% tolerance — the shape the results-only guard is
    // blind to
    let ctx = db::testutil::fresh_db().await;
    let covered: IpAddr = "192.0.2.10".parse().unwrap();
    let orphan: IpAddr = "203.0.113.7".parse().unwrap();
    store_result(&ctx.db, covered, Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    // 1 clean result + 1 stale rdap error = 1/2 = 50% stale, over 5%.
    attach_rdap_errors(&ctx.db, orphan, Registry::Arin, 1).await;
    // WHEN sweeping with the default tolerance
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");
    // THEN the guard trips on the RDAP-error share and the whole sweep
    // stands down — the orphan error survives
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Skipped(SweepSkipReason::VolumeTolerance)
    );
    assert_eq!(
        total_rdap_errors(&ctx.db).await,
        1,
        "the guard left the rdap error in place"
    );
}

// ---- the disjointness guard -------------------------------------------------

/// 99 delegated rows + 1 stale row with `entries` cascaded attachments: a
/// 1% stale share, comfortably inside the default tolerance, so the volume
/// guard is never what saves the row.
async fn mostly_fresh_with_one_stale(ctx: &db::testutil::TestDb, stale_addr: IpAddr, entries: u64) {
    for i in 0..99u8 {
        let addr: IpAddr = format!("192.0.2.{i}").parse().unwrap();
        store_result(&ctx.db, addr, Registry::Arin).await;
    }
    store_result(&ctx.db, stale_addr, Registry::Arin).await;
    if entries > 0 {
        attach_entries(&ctx.db, stale_addr, entries).await;
    }
    delegate(&ctx.db, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
}

#[tokio::test]
async fn overlapping_delegations_stop_the_whole_sweep() {
    // GIVEN a stale row that the sweep would otherwise delete, plus a pair of
    // arin networks that overlap — the shape that makes the single-candidate
    // b-tree probe answer "not covered" for an address that *is* covered.
    let ctx = db::testutil::fresh_db().await;
    let stale_addr: IpAddr = "192.0.3.10".parse().unwrap();
    mostly_fresh_with_one_stale(&ctx, stale_addr, 3).await;
    delegate(
        &ctx.db,
        &[
            delegated(Registry::Arin, "10.0.0.0/24"),
            delegated(Registry::Arin, "10.0.0.3/31"),
        ],
    )
    .await;

    // AND the row really is doomed, so it is the guard that saves it
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    assert_eq!(
        results::count_stale_results_tx(&mut tx, Registry::Arin)
            .await
            .unwrap(),
        1,
        "fixture must leave exactly one stale row"
    );
    tx.rollback().await.expect("rollback");

    // WHEN sweeping
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");

    // THEN the sweep refuses to probe an unsound table at all
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Skipped(SweepSkipReason::OverlappingDelegations)
    );
    assert_eq!(report.results_deleted(), 0);
    assert!(
        results::get_rdap_result(&ctx.db, stale_addr)
            .await
            .unwrap()
            .is_some(),
        "the guard must delete nothing"
    );
    assert_eq!(total_entries(&ctx.db).await, 3, "nor cascade anything");
}

#[tokio::test]
async fn disjoint_delegations_let_the_same_stale_row_be_deleted() {
    // GIVEN the identical fixture minus the overlapping pair — the control
    // that proves the guard above is doing the work, not the fixture
    let ctx = db::testutil::fresh_db().await;
    let stale_addr: IpAddr = "192.0.3.10".parse().unwrap();
    mostly_fresh_with_one_stale(&ctx, stale_addr, 3).await;
    delegate(
        &ctx.db,
        &[
            delegated(Registry::Arin, "10.0.0.0/28"),
            delegated(Registry::Arin, "10.0.0.16/28"),
        ],
    )
    .await;

    // WHEN sweeping
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");

    // THEN the doomed row goes, as it did before the guard existed
    assert_eq!(only_executed(&report), (1, 3, 0, 0));
    assert!(
        results::get_rdap_result(&ctx.db, stale_addr)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(total_entries(&ctx.db).await, 0);
}

#[tokio::test]
async fn the_disjointness_guard_runs_even_for_a_dry_run() {
    // GIVEN the overlapping table and a dry run, which deletes nothing anyway
    let ctx = db::testutil::fresh_db().await;
    let stale_addr: IpAddr = "192.0.3.10".parse().unwrap();
    mostly_fresh_with_one_stale(&ctx, stale_addr, 0).await;
    delegate(
        &ctx.db,
        &[
            delegated(Registry::Arin, "10.0.0.0/24"),
            delegated(Registry::Arin, "10.0.0.3/31"),
        ],
    )
    .await;

    // WHEN dry-run sweeping
    let config = SweepConfig {
        dry_run: true,
        ..SweepConfig::default()
    };
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &config)
        .await
        .expect("sweep");

    // THEN it still refuses: a count produced by an unsound predicate would
    // misreport what a real run would do
    assert_eq!(
        report.sweeps[0].outcome,
        SweepOutcome::Skipped(SweepSkipReason::OverlappingDelegations)
    );
}

#[tokio::test]
async fn a_v4_result_is_stale_when_the_registry_delegates_only_v6() {
    // GIVEN an arin delegation of the whole v6 space and one v4 result whose
    // bytes fall *inside* those bounds under memcmp: `0.0.0.1` is
    // `00 00 00 01`, and the v6 bounds run `0000..00` through `ffff..ff`.
    // Remove the `family = family(addr)` arm from the probe and this address
    // reads as covered — `net_start <= addr` and `cand_end >= addr` both hold
    // across the length mismatch — so the purge would keep a row that has no
    // delegation behind it at all.
    let ctx = db::testutil::fresh_db().await;
    let v4: IpAddr = "0.0.0.1".parse().unwrap();
    // 99 covered v6 results hold the stale share at 1%, so the volume guard
    // stays out of the way and the family filter is the only thing deciding.
    for i in 0..99u8 {
        let addr: IpAddr = format!("2001:db8::{i:x}").parse().unwrap();
        store_result(&ctx.db, addr, Registry::Arin).await;
    }
    store_result(&ctx.db, v4, Registry::Arin).await;
    delegate(&ctx.db, &[delegated(Registry::Arin, "::/0")]).await;

    // AND exactly one row reads stale, the v4 one
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    assert_eq!(
        results::count_stale_results_tx(&mut tx, Registry::Arin)
            .await
            .unwrap(),
        1,
        "only the v4 row may read stale"
    );
    tx.rollback().await.expect("rollback");

    // WHEN sweeping
    let report = stale::sweep_registries(&ctx.db, &[Registry::Arin], &SweepConfig::default())
        .await
        .expect("sweep");

    // THEN the undelegated v4 row goes and all 99 v6 rows stay
    assert_eq!(only_executed(&report), (1, 0, 0, 0));
    assert!(
        results::get_rdap_result(&ctx.db, v4)
            .await
            .unwrap()
            .is_none(),
        "the v4 row must be purged"
    );
    assert_eq!(
        results::count_results_for_registry(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        99,
        "no v6 row may be purged"
    );
}
