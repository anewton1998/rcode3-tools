//! Integration tests for the DB-backed enqueue pipeline, against a real
//! Postgres via `db::testutil`. Run with `cargo test -p task-bin` (Docker).

use std::collections::HashSet;
use std::path::PathBuf;

use db::results::{Registry, all_registries};
use task_bin::nro::NRO_BASE_NAME;
use task_bin::nro_queue::{self, EnqueueConfig, EnqueueStats, topic_for};

/// A fixture with one of each skipped record kind plus two RIR entries.
const FIXTURE: &str = "2|nro|20261108|775178|19821213|20261108|+0000\n\
nro|*|asn|*|117676|summary\n\
nro|*|ipv4|*|271419|summary\n\
nro|*|ipv6|*|386083|summary\n\
iana|ZZ|asn|0|1|20140311|reserved|ietf|iana\n\
arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c|e-stats\n\
ripencc|EU|asn|7|1|19930901|assigned|8c44e083-7a7a-4853-a906-c7ca5b1167d9|e-stats\n";

/// The full allowed set (every RIR idle) — the common case for these tests.
fn all_allowed() -> HashSet<Registry> {
    all_registries().into_iter().collect()
}

/// Total `pending` rows summed across every per-registry queue topic.
async fn pending_across_registries(db: &db::Db) -> i64 {
    let mut total = 0;
    for registry in all_registries() {
        let counts = db::queue::count_by_status(db, &topic_for(&registry))
            .await
            .expect("counts");
        total += counts
            .get(&db::queue::JobStatus::Pending)
            .copied()
            .unwrap_or(0);
    }
    total
}

#[tokio::test]
async fn enqueue_counts_skips_and_inserts() {
    // GIVEN a fresh database
    let ctx = db::testutil::fresh_db().await;
    // WHEN the fixture is enqueued with content-addressed dedup, all registries idle
    let stats =
        nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 1, &all_allowed())
            .await
            .expect("enqueue");
    // THEN the skips and the insert count are as expected (the two RIR lines,
    // both ASN records → two ASN rows, no networks)
    assert_eq!(
        stats,
        EnqueueStats {
            enqueued: 2,
            deduped: 0,
            skipped_serial: 1,
            skipped_summary: 3,
            skipped_iana: 1,
            skipped_busy: 0,
            networks_upserted: 0,
            asns_upserted: 2,
        }
    );
    assert_eq!(pending_across_registries(&ctx.db).await, 2);
}

#[tokio::test]
async fn re_enqueue_same_lines_is_deduped() {
    // GIVEN a fixture already enqueued with content-addressed dedup
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 4, &all_allowed())
        .await
        .expect("first enqueue");
    // WHEN the same lines are enqueued again
    let second =
        nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 4, &all_allowed())
            .await
            .expect("second enqueue");
    // THEN nothing new is inserted — everything deduped
    assert_eq!(second.enqueued, 0);
    assert_eq!(second.deduped, 2);
    assert_eq!(pending_across_registries(&ctx.db).await, 2);
}

#[tokio::test]
async fn new_snapshot_with_one_changed_record_inserts_only_the_change() {
    // GIVEN a fixture enqueued from one snapshot (content-addressed)
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 4, &all_allowed())
        .await
        .expect("enqueue first snapshot");
    // WHEN a newer snapshot arrives with one record changed (status + hash)
    let new_snapshot = FIXTURE.replace(
        "arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c",
        "arin|US|asn|1|1|20010920|available|9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    );
    let second = nro_queue::enqueue_stats(
        &ctx.db,
        new_snapshot.as_bytes(),
        None,
        None,
        4,
        &all_allowed(),
    )
    .await
    .expect("enqueue second snapshot");
    // THEN only the changed record inserts; the unchanged one dedups
    assert_eq!(second.enqueued, 1);
    assert_eq!(second.deduped, 1);
    assert_eq!(pending_across_registries(&ctx.db).await, 3);
}

#[tokio::test]
async fn refresh_salt_requeues_seen_lines() {
    // GIVEN a fixture already enqueued content-addressed
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 4, &all_allowed())
        .await
        .expect("first enqueue");
    // WHEN the same lines are enqueued under a refresh salt
    let second = nro_queue::enqueue_stats(
        &ctx.db,
        FIXTURE.as_bytes(),
        Some("serial-2"),
        None,
        4,
        &all_allowed(),
    )
    .await
    .expect("refresh enqueue");
    // THEN every line re-enqueues — the salted keys never collided
    assert_eq!(second.enqueued, 2);
    assert_eq!(second.deduped, 0);
    assert_eq!(pending_across_registries(&ctx.db).await, 4);
}

#[tokio::test]
async fn content_run_after_refresh_inserts_bare_keys() {
    // GIVEN a fixture enqueued under a refresh salt
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(
        &ctx.db,
        FIXTURE.as_bytes(),
        Some("serial-1"),
        None,
        4,
        &all_allowed(),
    )
    .await
    .expect("refresh enqueue");
    // WHEN the same lines are enqueued content-addressed afterwards
    let second =
        nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 4, &all_allowed())
            .await
            .expect("content enqueue");
    // THEN the bare keys are fresh — neither mode shadows the other
    assert_eq!(second.enqueued, 2);
    assert_eq!(second.deduped, 0);
}

#[tokio::test]
async fn same_salt_is_idempotent() {
    // GIVEN a fixture enqueued under a refresh salt
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(
        &ctx.db,
        FIXTURE.as_bytes(),
        Some("serial-1"),
        None,
        4,
        &all_allowed(),
    )
    .await
    .expect("first refresh");
    // WHEN the same salted run repeats
    let second = nro_queue::enqueue_stats(
        &ctx.db,
        FIXTURE.as_bytes(),
        Some("serial-1"),
        None,
        4,
        &all_allowed(),
    )
    .await
    .expect("second refresh");
    // THEN the refresh run is idempotent per snapshot
    assert_eq!(second.enqueued, 0);
    assert_eq!(second.deduped, 2);
}

#[tokio::test]
async fn changed_line_inserts_under_content_dedup() {
    // GIVEN one record already enqueued content-addressed
    let ctx = db::testutil::fresh_db().await;
    let line = "arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c|e-stats\n";
    nro_queue::enqueue_stats(&ctx.db, line.as_bytes(), None, None, 4, &all_allowed())
        .await
        .expect("first enqueue");
    // WHEN the same record arrives with a changed integrity hash
    let changed = "arin|US|asn|1|1|20010920|assigned|ffffffffffffffffffffffffffffffff|e-stats\n";
    let second =
        nro_queue::enqueue_stats(&ctx.db, changed.as_bytes(), None, None, 4, &all_allowed())
            .await
            .expect("second enqueue");
    // THEN the changed record inserts as a new key
    assert_eq!(second.enqueued, 1);
    assert_eq!(second.deduped, 0);
    // AND re-running the changed line dedups against itself
    let third =
        nro_queue::enqueue_stats(&ctx.db, changed.as_bytes(), None, None, 4, &all_allowed())
            .await
            .expect("third enqueue");
    assert_eq!(third.enqueued, 0);
    assert_eq!(third.deduped, 1);
}

#[tokio::test]
async fn enqueue_of_only_skipped_lines_yields_no_rows() {
    // GIVEN a stream with nothing but skipped records
    let ctx = db::testutil::fresh_db().await;
    let skipped = "2|nro|20261108|775178|19821213|20261108|+0000\n\
nro|*|asn|*|117676|summary\n\
iana|ZZ|asn|0|1|20140311|reserved|ietf|iana\n";
    // WHEN enqueued
    let stats =
        nro_queue::enqueue_stats(&ctx.db, skipped.as_bytes(), None, None, 4, &all_allowed())
            .await
            .expect("enqueue");
    // THEN nothing is inserted
    assert_eq!(stats.enqueued, 0);
    assert_eq!(stats.skipped_serial, 1);
    assert_eq!(stats.skipped_summary, 1);
    assert_eq!(stats.skipped_iana, 1);
    assert_eq!(stats.networks_upserted, 0);
    assert_eq!(stats.asns_upserted, 0);
}

#[tokio::test]
async fn enqueue_populates_the_delegation_tables() {
    // GIVEN a stream with one IPv4, one IPv6 and one ASN record
    let ctx = db::testutil::fresh_db().await;
    let stream = "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|APNIC-ORG|e-stats\n\
ripencc|DE|ipv6|2001:db8::|32|20100101|assigned|RIPE-ORG|e-stats\n\
arin|US|asn|64496|5|20200102|assigned|ARIN-ORG|e-stats\n";
    // WHEN enqueued with a snapshot serial
    let stats = nro_queue::enqueue_stats(
        &ctx.db,
        stream.as_bytes(),
        None,
        Some("775178"),
        4,
        &all_allowed(),
    )
    .await
    .expect("enqueue");
    // THEN the queue got three rows and the tables got two networks + one range
    assert_eq!(stats.enqueued, 3);
    assert_eq!(stats.networks_upserted, 2);
    assert_eq!(stats.asns_upserted, 1);
    // AND the records landed in their own per-registry topics
    assert_eq!(
        db::queue::count_by_status(&ctx.db, &topic_for(&Registry::Apnic))
            .await
            .expect("apnic counts")
            .get(&db::queue::JobStatus::Pending),
        Some(&1)
    );
    assert_eq!(
        db::queue::count_by_status(&ctx.db, &topic_for(&Registry::Arin))
            .await
            .expect("arin counts")
            .get(&db::queue::JobStatus::Pending),
        Some(&1)
    );
    // AND the networks are queryable by containment with the org + serial
    let hits = db::nro::networks_containing(&ctx.db, "1.0.0.5/32".parse().expect("cidr"))
        .await
        .expect("containment");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].registry, Registry::Apnic);
    assert_eq!(hits[0].reg_id.as_deref(), Some("APNIC-ORG"));
    assert_eq!(hits[0].snapshot_serial.as_deref(), Some("775178"));
    // AND the ASN range resolves back to its org's networks via the cross join
    let asns = db::nro::asns_for_org(&ctx.db, Registry::Arin, "ARIN-ORG")
        .await
        .expect("asns for org");
    assert_eq!(asns.len(), 1);
    assert_eq!((asns[0].asn_start, asns[0].asn_end), (64496, 64500));
}

#[tokio::test]
async fn enqueue_decomposes_a_non_cidr_record_into_multiple_network_rows() {
    // GIVEN a non-CIDR IPv4 record (196608 hosts)
    let ctx = db::testutil::fresh_db().await;
    let stream = "ripencc|US|ipv4|13.120.0.0|196608|19860425|assigned|RIPE-ORG|e-stats\n";
    // WHEN enqueued
    let stats = nro_queue::enqueue_stats(&ctx.db, stream.as_bytes(), None, None, 4, &all_allowed())
        .await
        .expect("enqueue");
    // THEN the single record became several canonical network rows
    assert_eq!(stats.enqueued, 1);
    assert!(
        stats.networks_upserted > 1,
        "expected the non-CIDR record to decompose into >1 row, got {}",
        stats.networks_upserted
    );
    // AND the whole original range is covered by containment
    let hits = db::nro::networks_contained_by(&ctx.db, "13.120.0.0/11".parse().expect("cidr"))
        .await
        .expect("contained");
    assert_eq!(hits.len(), stats.networks_upserted as usize);
}

#[tokio::test]
async fn busy_registry_is_skipped_but_still_upserts() {
    // GIVEN only ARIN is idle (ripe is "busy" → excluded from the allowed set)
    let ctx = db::testutil::fresh_db().await;
    let allowed: HashSet<Registry> = [Registry::Arin].into_iter().collect();
    // WHEN the fixture (one arin + one ripencc ASN record) is enqueued
    let stats = nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 4, &allowed)
        .await
        .expect("enqueue");
    // THEN only the arin record enqueues; the ripencc record is skipped-busy
    assert_eq!(stats.enqueued, 1);
    assert_eq!(stats.skipped_busy, 1);
    // AND the reference-table upserts are NOT gated — both ASN rows still land
    assert_eq!(stats.asns_upserted, 2);
    // AND the queue holds exactly the arin row, nothing in the ripe topic
    assert_eq!(
        db::queue::count_by_status(&ctx.db, &topic_for(&Registry::Arin))
            .await
            .expect("arin counts")
            .get(&db::queue::JobStatus::Pending),
        Some(&1)
    );
    assert_eq!(
        db::queue::count_by_status(&ctx.db, &topic_for(&Registry::Ripencc))
            .await
            .expect("ripe counts")
            .get(&db::queue::JobStatus::Pending),
        None
    );
}

#[tokio::test]
async fn empty_allowed_set_skips_every_record() {
    // GIVEN no registry is idle
    let ctx = db::testutil::fresh_db().await;
    let allowed: HashSet<Registry> = HashSet::new();
    // WHEN the fixture is enqueued
    let stats = nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, None, 4, &allowed)
        .await
        .expect("enqueue");
    // THEN nothing enqueues but the reference tables still advance
    assert_eq!(stats.enqueued, 0);
    assert_eq!(stats.skipped_busy, 2);
    assert_eq!(stats.asns_upserted, 2);
    assert_eq!(pending_across_registries(&ctx.db).await, 0);
}

/// Create a uniquely-named temp directory for an orchestrator test.
fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "task-bin-enqueue-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Build an [`EnqueueConfig`] pointing at `work_dir` / optional `stats_file`.
fn config(work_dir: PathBuf, stats_file: Option<PathBuf>, force: bool) -> EnqueueConfig {
    EnqueueConfig {
        work_dir,
        base_name: NRO_BASE_NAME.to_string(),
        stats_file,
        refresh: false,
        batch_size: 4,
        force,
        dequeue_idle_max_secs: 120,
        keep_days: 30,
    }
}

#[tokio::test]
async fn orchestrator_enqueues_explicit_file_when_forced() {
    // GIVEN a fixture file and force set (bypasses the idle gate on a fresh DB)
    let ctx = db::testutil::fresh_db().await;
    let dir = temp_dir("forced");
    let file = dir.join("snapshot");
    std::fs::write(&file, FIXTURE).expect("write fixture");
    let cfg = config(dir.clone(), Some(file.clone()), true);
    // WHEN the orchestrator runs
    let report = nro_queue::run(&ctx.db, &cfg).await.expect("run");
    // THEN it read the explicit file, forced every registry and enqueued the
    // two RIR records (skipping serial/summary/iana)
    assert!(!report.refused);
    assert!(report.forced);
    assert_eq!(report.source, file);
    assert_eq!(report.snapshot_serial.as_deref(), Some("775178"));
    assert_eq!(report.stats.enqueued, 2);
    assert_eq!(report.stats.skipped_serial, 1);
    assert_eq!(report.stats.skipped_summary, 3);
    assert_eq!(report.stats.skipped_iana, 1);
    assert_eq!(report.allowed.len(), 5);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn orchestrator_refuses_when_no_worker_is_idle() {
    // GIVEN a fixture file and no force, on a fresh DB where no dequeue worker
    // has ever run (so none reports idle)
    let ctx = db::testutil::fresh_db().await;
    let dir = temp_dir("refuse");
    let file = dir.join("snapshot");
    std::fs::write(&file, FIXTURE).expect("write fixture");
    let cfg = config(dir.clone(), Some(file.clone()), false);
    // WHEN the orchestrator runs
    let report = nro_queue::run(&ctx.db, &cfg).await.expect("run");
    // THEN the gate refuses: nothing allowed, no counters, every registry
    // observed as not idle
    assert!(report.refused);
    assert!(!report.forced);
    assert!(report.allowed.is_empty());
    assert_eq!(report.stats, EnqueueStats::default());
    assert_eq!(report.dequeue_states.len(), 5);
    assert!(report.dequeue_states.iter().all(|(_, s)| !s.idle));
    assert_eq!(pending_across_registries(&ctx.db).await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn orchestrator_discovers_latest_file_in_work_dir() {
    // GIVEN a timestamped snapshot in the work dir and no explicit stats_file
    let ctx = db::testutil::fresh_db().await;
    let dir = temp_dir("discover");
    let named = dir.join(format!("{NRO_BASE_NAME}-20261108T145855Z"));
    std::fs::write(&named, FIXTURE).expect("write fixture");
    let cfg = config(dir.clone(), None, true);
    // WHEN the orchestrator runs
    let report = nro_queue::run(&ctx.db, &cfg).await.expect("run");
    // THEN it discovered the timestamped file and enqueued from it
    assert_eq!(report.source, named);
    assert_eq!(report.stats.enqueued, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn orchestrator_errors_on_missing_stats_file() {
    // GIVEN an explicit stats_file that does not exist
    let ctx = db::testutil::fresh_db().await;
    let dir = temp_dir("missing");
    let missing = dir.join("nope");
    let cfg = config(dir.clone(), Some(missing), true);
    // WHEN the orchestrator runs
    let err = nro_queue::run(&ctx.db, &cfg)
        .await
        .expect_err("missing file must fail");
    // THEN it surfaces as a stats-file resolution error
    assert!(matches!(err, nro_queue::EnqueueError::Nro(_)));
    let _ = std::fs::remove_dir_all(&dir);
}
