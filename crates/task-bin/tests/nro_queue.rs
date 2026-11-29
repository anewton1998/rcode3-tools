//! Integration tests for the DB-backed enqueue pipeline, against a real
//! Postgres via `db::testutil`. Run with `cargo test -p task-bin` (Docker).

use task_bin::nro_queue::{self, EnqueueStats};

/// A fixture with one of each skipped record kind plus two RIR entries.
const FIXTURE: &str = "2|nro|20261108|775178|19821213|20261108|+0000\n\
nro|*|asn|*|117676|summary\n\
nro|*|ipv4|*|271419|summary\n\
nro|*|ipv6|*|386083|summary\n\
iana|ZZ|asn|0|1|20140311|reserved|ietf|iana\n\
arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c|e-stats\n\
ripencc|EU|asn|7|1|19930901|assigned|8c44e083-7a7a-4853-a906-c7ca5b1167d9|e-stats\n";

#[tokio::test]
async fn enqueue_counts_skips_and_inserts() {
    // GIVEN a fresh database
    let ctx = db::testutil::fresh_db().await;
    // WHEN the fixture is enqueued with content-addressed dedup
    let stats = nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, 1)
        .await
        .expect("enqueue");
    // THEN the skips and the insert count are as expected (the two RIR lines)
    assert_eq!(
        stats,
        EnqueueStats {
            enqueued: 2,
            deduped: 0,
            skipped_serial: 1,
            skipped_summary: 3,
            skipped_iana: 1,
        }
    );
    let counts = db::queue::count_by_status(&ctx.db, nro_queue::NRO_TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&2));
}

#[tokio::test]
async fn re_enqueue_same_lines_is_deduped() {
    // GIVEN a fixture already enqueued with content-addressed dedup
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, 4)
        .await
        .expect("first enqueue");
    // WHEN the same lines are enqueued again
    let second = nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, 4)
        .await
        .expect("second enqueue");
    // THEN nothing new is inserted — everything deduped
    assert_eq!(second.enqueued, 0);
    assert_eq!(second.deduped, 2);
    let counts = db::queue::count_by_status(&ctx.db, nro_queue::NRO_TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&2));
}

#[tokio::test]
async fn new_snapshot_with_one_changed_record_inserts_only_the_change() {
    // GIVEN a fixture enqueued from one snapshot (content-addressed)
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, 4)
        .await
        .expect("enqueue first snapshot");
    // WHEN a newer snapshot arrives with one record changed (status + hash)
    let new_snapshot = FIXTURE.replace(
        "arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c",
        "arin|US|asn|1|1|20010920|available|9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    );
    let second = nro_queue::enqueue_stats(&ctx.db, new_snapshot.as_bytes(), None, 4)
        .await
        .expect("enqueue second snapshot");
    // THEN only the changed record inserts; the unchanged one dedups
    assert_eq!(second.enqueued, 1);
    assert_eq!(second.deduped, 1);
    let counts = db::queue::count_by_status(&ctx.db, nro_queue::NRO_TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&3));
}

#[tokio::test]
async fn refresh_salt_requeues_seen_lines() {
    // GIVEN a fixture already enqueued content-addressed
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, 4)
        .await
        .expect("first enqueue");
    // WHEN the same lines are enqueued under a refresh salt
    let second = nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), Some("serial-2"), 4)
        .await
        .expect("refresh enqueue");
    // THEN every line re-enqueues — the salted keys never collided
    assert_eq!(second.enqueued, 2);
    assert_eq!(second.deduped, 0);
    let counts = db::queue::count_by_status(&ctx.db, nro_queue::NRO_TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&4));
}

#[tokio::test]
async fn content_run_after_refresh_inserts_bare_keys() {
    // GIVEN a fixture enqueued under a refresh salt
    let ctx = db::testutil::fresh_db().await;
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), Some("serial-1"), 4)
        .await
        .expect("refresh enqueue");
    // WHEN the same lines are enqueued content-addressed afterwards
    let second = nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), None, 4)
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
    nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), Some("serial-1"), 4)
        .await
        .expect("first refresh");
    // WHEN the same salted run repeats
    let second = nro_queue::enqueue_stats(&ctx.db, FIXTURE.as_bytes(), Some("serial-1"), 4)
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
    nro_queue::enqueue_stats(&ctx.db, line.as_bytes(), None, 4)
        .await
        .expect("first enqueue");
    // WHEN the same record arrives with a changed integrity hash
    let changed = "arin|US|asn|1|1|20010920|assigned|ffffffffffffffffffffffffffffffff|e-stats\n";
    let second = nro_queue::enqueue_stats(&ctx.db, changed.as_bytes(), None, 4)
        .await
        .expect("second enqueue");
    // THEN the changed record inserts as a new key
    assert_eq!(second.enqueued, 1);
    assert_eq!(second.deduped, 0);
    // AND re-running the changed line dedups against itself
    let third = nro_queue::enqueue_stats(&ctx.db, changed.as_bytes(), None, 4)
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
    let stats = nro_queue::enqueue_stats(&ctx.db, skipped.as_bytes(), None, 4)
        .await
        .expect("enqueue");
    // THEN nothing is inserted
    assert_eq!(stats.enqueued, 0);
    assert_eq!(stats.skipped_serial, 1);
    assert_eq!(stats.skipped_summary, 1);
    assert_eq!(stats.skipped_iana, 1);
}
