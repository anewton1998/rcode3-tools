//! Integration tests for the DB-backed dequeue pipeline, against a real
//! Postgres via `db::testutil`. Run with `cargo test -p task-bin` (Docker).
//!
//! The dry-run tests exercise the claim / classify / release path with no
//! network. The real-RDAP test is `#[ignore]`d (it hits the live internet).

use std::sync::Arc;
use std::time::Duration;

use icann_rdap_client::prelude::{ClientConfig, MemoryBootstrapStore, create_client};
use task_bin::nro_dequeue::{DequeueConfig, dequeue_all};
use task_bin::nro_queue::NRO_TOPIC;
use task_bin::shutdown::Shutdown;

/// Build the RDAP + geofeed clients the dequeue needs (unused in dry-run).
fn build_clients() -> (
    icann_rdap_client::http::Client,
    MemoryBootstrapStore,
    reqwest::Client,
) {
    let client = create_client(&ClientConfig::default()).expect("rdap client");
    let store = MemoryBootstrapStore::new();
    let geofeed_client = reqwest::Client::new();
    (client, store, geofeed_client)
}

fn dry_config(max_items: Option<usize>) -> DequeueConfig {
    DequeueConfig {
        // Dry-run never reaches the limiter, so any valid (non-zero)
        // rate/burst pair works here.
        requests_per_min: 6_000,
        burst: 1,
        lease: Duration::from_secs(30),
        max_attempts: 3,
        retry_backoff: Duration::from_secs(1),
        claim_batch: 50,
        dry_run: true,
        max_items,
        // One-shot drain for the dry-run tests; the graceful-shutdown test
        // overrides this to exercise serve mode.
        idle_poll: None,
        // These tests don't exercise run-history reporting.
        run_id: None,
    }
}

#[tokio::test]
async fn dry_run_counts_and_restores_the_queue() {
    // GIVEN a queue with two IP records and one AS record (distinct registries)
    let ctx = db::testutil::fresh_db().await;
    db::queue::enqueue(
        &ctx.db,
        NRO_TOPIC,
        "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A|e-stats",
        "apnic",
        None,
    )
    .await
    .expect("enqueue apnic");
    db::queue::enqueue(
        &ctx.db,
        NRO_TOPIC,
        "arin|US|asn|1|1|20010920|assigned|e5|e-stats",
        "arin",
        None,
    )
    .await
    .expect("enqueue arin");
    db::queue::enqueue(
        &ctx.db,
        NRO_TOPIC,
        "ripencc|DE|ipv6|2001:db8::|32|20100101|assigned|b|e-stats",
        "ripencc",
        None,
    )
    .await
    .expect("enqueue ripencc");

    let (client, store, geofeed) = build_clients();

    // WHEN drained in dry-run (no network, no stores)
    let stats = dequeue_all(
        &ctx.db,
        &client,
        &store,
        &geofeed,
        &dry_config(None),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the counts reflect the fixture
    assert_eq!(stats.processed, 2);
    assert_eq!(stats.discarded_asn, 1);
    assert_eq!(stats.queried, 0);
    assert_eq!(stats.saved, 0);
    // AND the queue is fully restored to pending (nothing consumed)
    let counts = db::queue::count_by_status(&ctx.db, NRO_TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&3));
    assert_eq!(counts.get(&db::queue::JobStatus::Done), None);
}

#[tokio::test]
async fn max_items_releases_the_remainder() {
    // GIVEN two IP records in two registries and a run capped at one
    let ctx = db::testutil::fresh_db().await;
    db::queue::enqueue(
        &ctx.db,
        NRO_TOPIC,
        "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A|e-stats",
        "apnic",
        None,
    )
    .await
    .expect("enqueue apnic");
    db::queue::enqueue(
        &ctx.db,
        NRO_TOPIC,
        "ripencc|DE|ipv4|192.0.2.0|256|20110811|assigned|B|e-stats",
        "ripencc",
        None,
    )
    .await
    .expect("enqueue ripencc");

    let (client, store, geofeed) = build_clients();

    // WHEN drained in dry-run capped at one item
    let stats = dequeue_all(
        &ctx.db,
        &client,
        &store,
        &geofeed,
        &dry_config(Some(1)),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN only one was processed and both remain pending
    assert_eq!(stats.processed, 1);
    let counts = db::queue::count_by_status(&ctx.db, NRO_TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&2));
}

#[tokio::test]
#[ignore = "hits the live RDAP internet; run explicitly with `-- --ignored`"]
async fn real_query_stores_a_result() {
    // GIVEN a queue with one real, RDAP-resolvable address (APNIC 1.0.0.0)
    let ctx = db::testutil::fresh_db().await;
    db::queue::enqueue(
        &ctx.db,
        NRO_TOPIC,
        "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A|e-stats",
        "apnic",
        None,
    )
    .await
    .expect("enqueue");

    let (client, store, geofeed) = build_clients();
    let config = DequeueConfig {
        requests_per_min: 6_000,
        burst: 1,
        lease: Duration::from_secs(60),
        max_attempts: 2,
        retry_backoff: Duration::from_secs(1),
        claim_batch: 10,
        dry_run: false,
        max_items: Some(1),
        idle_poll: None,
        run_id: None,
    };

    // WHEN drained for real
    let stats = dequeue_all(
        &ctx.db,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN a result row was stored for the address
    assert_eq!(stats.saved, 1);
    let addr: std::net::IpAddr = "1.0.0.0".parse().unwrap();
    let stored = db::results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get result")
        .expect("result present");
    assert_eq!(stored.registry, db::results::Registry::Apnic);
}

#[tokio::test]
async fn graceful_shutdown_releases_unstarted_jobs() {
    // GIVEN a queue with three IP records across three registries
    let ctx = db::testutil::fresh_db().await;
    for (registry, payload) in [
        (
            "apnic",
            "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A|e-stats",
        ),
        (
            "arin",
            "arin|US|ipv4|2.0.0.0|256|20110811|assigned|B|e-stats",
        ),
        (
            "ripencc",
            "ripencc|DE|ipv4|192.0.2.0|256|20110811|assigned|C|e-stats",
        ),
    ] {
        db::queue::enqueue(&ctx.db, NRO_TOPIC, payload, registry, None)
            .await
            .expect("enqueue");
    }

    let (client, store, geofeed) = build_clients();
    // ...run in serve mode (idle-poll set) so it would otherwise never return.
    let mut config = dry_config(None);
    config.idle_poll = Some(Duration::from_millis(50));

    // ...and request shutdown shortly after the run starts.
    let shutdown = Arc::new(Shutdown::new());
    let trigger = {
        let s = Arc::clone(&shutdown);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            s.trigger();
        })
    };

    // WHEN drained in serve mode and shut down concurrently
    let stats = tokio::time::timeout(
        Duration::from_secs(10),
        dequeue_all(&ctx.db, &client, &store, &geofeed, &config, &shutdown),
    )
    .await
    .expect("dequeue should return after shutdown, not hang")
    .expect("no error");

    // THEN the run terminated promptly and the queue is fully restored to
    // pending — every claimed-but-unstarted row was released, none left running.
    let counts = db::queue::count_by_status(&ctx.db, NRO_TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&3));
    assert_eq!(counts.get(&db::queue::JobStatus::Running), None);
    // AND in dry-run nothing was queried or stored regardless of how many were seen.
    assert_eq!(stats.queried, 0);
    assert_eq!(stats.saved, 0);
    trigger.await.expect("trigger task ran");
}

#[tokio::test]
async fn heartbeat_reports_idle_on_empty_queue() {
    // GIVEN a run row and an empty queue
    let ctx = db::testutil::fresh_db().await;
    let run_id = db::task_runs::start_run(&ctx.db, "nro-dequeue")
        .await
        .expect("start run");
    let (client, store, geofeed) = build_clients();
    let mut config = dry_config(None);
    config.run_id = Some(run_id);

    // WHEN drained one-shot against the empty queue
    let stats = dequeue_all(
        &ctx.db,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN nothing was processed and the run row reports idle (the empty round
    // was heartbeated before the loop broke)
    assert_eq!(stats.processed, 0);
    let run = db::task_runs::latest_run(&ctx.db, "nro-dequeue")
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, db::task_runs::TaskRunStatus::Idle);
}

#[tokio::test]
async fn heartbeat_reports_idle_after_draining() {
    // GIVEN a run row and one queued IP record
    let ctx = db::testutil::fresh_db().await;
    let run_id = db::task_runs::start_run(&ctx.db, "nro-dequeue")
        .await
        .expect("start run");
    db::queue::enqueue(
        &ctx.db,
        NRO_TOPIC,
        "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A|e-stats",
        "apnic",
        None,
    )
    .await
    .expect("enqueue");
    let (client, store, geofeed) = build_clients();
    let mut config = dry_config(None);
    config.run_id = Some(run_id);

    // WHEN drained one-shot in dry-run
    let stats = dequeue_all(
        &ctx.db,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the record was seen, the heartbeat advanced (a productive round
    // fired), and the run ends idle once the queue drained
    assert_eq!(stats.processed, 1);
    let run = db::task_runs::latest_run(&ctx.db, "nro-dequeue")
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, db::task_runs::TaskRunStatus::Idle);
    assert!(run.heartbeat_at >= run.started_at);
}
