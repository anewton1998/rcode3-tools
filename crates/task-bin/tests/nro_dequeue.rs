//! Integration tests for the DB-backed dequeue pipeline, against a real
//! Postgres via `db::testutil`. Run with `cargo test -p task-bin` (Docker).
//!
//! Each worker drains one registry-scoped topic, so the single-topic tests call
//! `dequeue_all` with `topic_for(registry)`. The graceful-shutdown test fans out
//! several per-registry workers over a shared `Shutdown` to mirror the binary.
//! The status-handling tests (404 and 5xx) point the bootstrap store at a local
//! mock RDAP server, so the whole failure path is exercised without any live
//! RDAP traffic. The one real-RDAP test is `#[ignore]`d (it hits the live
//! internet).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use db::results::Registry;
use icann_rdap_client::http::Client as RdapClient;
use icann_rdap_client::iana::BootstrapStore;
use icann_rdap_client::prelude::{ClientConfig, MemoryBootstrapStore, create_client};
use icann_rdap_common::httpdata::HttpData;
use icann_rdap_common::iana::{IanaRegistry, IanaRegistryType, RdapBootstrapRegistry};
use task_bin::nro_dequeue::{DequeueConfig, DequeueStats, MetricsConfig, dequeue_all};
use task_bin::nro_queue::topic_for;
use task_bin::shutdown::Shutdown;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Build the RDAP + geofeed clients the dequeue needs (unused in dry-run).
fn build_clients() -> (
    Arc<icann_rdap_client::http::Client>,
    Arc<MemoryBootstrapStore>,
    Arc<reqwest::Client>,
) {
    let client = Arc::new(create_client(&ClientConfig::default()).expect("rdap client"));
    let store = Arc::new(MemoryBootstrapStore::new());
    let geofeed_client = Arc::new(reqwest::Client::new());
    (client, store, geofeed_client)
}

fn dry_config(registry: Registry, max_items: Option<usize>) -> DequeueConfig {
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
        registry,
        // The drain-edge sweep is off unless a test opts in explicitly.
        stale_sweep: None,
        // So is hourly metrics: these tests assert on stats, not the table.
        metrics: None,
    }
}

/// A real (non-dry-run) config for the mock-backed tests: fast rate, short
/// lease, two attempts so one failure requeues instead of going terminal.
fn live_config(registry: Registry) -> DequeueConfig {
    DequeueConfig {
        requests_per_min: 6_000,
        burst: 1,
        lease: Duration::from_secs(60),
        max_attempts: 2,
        retry_backoff: Duration::from_secs(1),
        claim_batch: 10,
        dry_run: false,
        max_items: None,
        idle_poll: None,
        run_id: None,
        registry,
        stale_sweep: None,
        metrics: None,
    }
}

/// The four stage counters as one tuple, so a test can compare all of them in
/// a single assert.
fn stage_counts(s: &DequeueStats) -> (usize, usize, usize, usize) {
    (
        s.rdap_failed,
        s.rdap_status_failed,
        s.geofeed_failed,
        s.store_failed,
    )
}

/// A throwaway HTTP/1.1 server that answers every request with the same canned
/// status and body, so the dequeue pipeline can be driven against a
/// controllable "RDAP server" without touching the internet. Returns the port
/// it listens on; the serving task lives until the test process ends.
async fn spawn_mock_rdap(status: u16, body: String) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock rdap bind");
    let port = listener.local_addr().expect("mock rdap addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            // Read (and discard) the request so the client finishes sending.
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 {status} Mock\r\ncontent-type: application/rdap+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    port
}

/// A mock that routes by request path instead of answering with one canned
/// status: an `/ip/…` request gets an RDAP `ip network` answer that advertises
/// a geofeed on this same host, and anything else — the geofeed download —
/// gets `geofeed_status`. One listener stands in for both an RDAP host and a
/// geofeed host whose feed is missing, with no port-timing assumptions.
async fn spawn_mock_rdap_with_broken_geofeed(geofeed_status: u16) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock rdap+geofeed bind");
    let port = listener
        .local_addr()
        .expect("mock rdap+geofeed addr")
        .port();
    let rdap_body = format!(
        r#"{{"objectClassName":"ip network","handle":"TEST-NET","startAddress":"1.0.0.0","endAddress":"1.0.0.255","ipVersion":"v4","links":[{{"rel":"self","href":"http://127.0.0.1:{port}/ip/1.0.0.0","type":"application/rdap+json"}},{{"rel":"geofeed","href":"http://127.0.0.1:{port}/geo.csv","type":"application/geofeed+csv"}}]}}"#
    );
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            // Read until the request line's terminator: a single read can
            // return a partial line, and a truncated path would misroute the
            // RDAP query into the geofeed branch.
            let mut head = Vec::new();
            let mut chunk = [0u8; 4096];
            while !head.windows(2).any(|w| w == b"\r\n") {
                let read = sock.read(&mut chunk).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&chunk[..read]);
            }
            // The request line's second token is the path we route on.
            let text = String::from_utf8_lossy(&head);
            let path = text.split_whitespace().nth(1).unwrap_or("");
            let (status, body) = if path.starts_with("/ip/") {
                (200u16, rdap_body.clone())
            } else {
                (
                    geofeed_status,
                    format!(r#"{{"errorCode":{geofeed_status},"title":"No such feed"}}"#),
                )
            };
            let response = format!(
                "HTTP/1.1 {status} Mock\r\ncontent-type: application/rdap+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    port
}

/// Seed a bootstrap store so every IPv4 query resolves to the mock server:
/// the registry claims `1.0.0.0/24` is served from `http://127.0.0.1:<port>`,
/// and the freshly-stamped `HttpData` stops the store treating that as expired
/// (which would send the client to the real IANA registry instead).
fn mock_bootstrap_store(port: u16) -> MemoryBootstrapStore {
    let store = MemoryBootstrapStore::new();
    let registry = IanaRegistry::RdapBootstrapRegistry(RdapBootstrapRegistry {
        version: "test".to_string(),
        publication: "2026-01-01T00:00:00Z".to_string(),
        description: None,
        services: vec![vec![
            vec!["1.0.0.0/24".to_string()],
            vec![format!("http://127.0.0.1:{port}")],
        ]],
    });
    let http_data = HttpData::now()
        .scheme("http".to_string())
        .host(format!("127.0.0.1:{port}"))
        .build();
    store
        .put_bootstrap_registry(&IanaRegistryType::RdapBootstrapIpv4, registry, http_data)
        .expect("seed mock bootstrap");
    store
}

/// An RDAP client that tolerates the mock's plain-HTTP base URL — the
/// production default is HTTPS-only.
fn mock_rdap_client() -> Arc<RdapClient> {
    let config = ClientConfig::builder().https_only(false).build();
    Arc::new(create_client(&config).expect("mock rdap client"))
}

/// Enqueue one APNIC ipv4 record for `addr` onto `topic`.
async fn enqueue_apnic_ipv4(db: &db::Db, topic: &str, addr: &str) {
    let payload = format!("apnic|AU|ipv4|{addr}|256|20110811|assigned|A|e-stats");
    db::queue::enqueue(db, topic, &payload, "apnic", None)
        .await
        .expect("enqueue apnic ipv4");
}

/// The `last_error` recorded against the single job on `topic`. `db`'s `Job`
/// row type does not carry the column, so the failure text is read directly.
async fn only_job_last_error(db: &db::Db, topic: &str) -> Option<String> {
    sqlx::query_scalar("SELECT last_error FROM queue_jobs WHERE topic = $1")
        .bind(topic)
        .fetch_one(db.pool())
        .await
        .expect("read last_error")
}

/// A `MakeWriter` that appends everything it is handed to a shared buffer, so
/// a test can assert on what the worker actually logged.
#[derive(Clone)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.0.lock().expect("log buffer");
        std::io::Write::write(&mut *guard, buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut guard = self.0.lock().expect("log buffer");
        std::io::Write::flush(&mut *guard)
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Install a capturing `tracing` subscriber for one drain and return the
/// stats alongside everything the worker logged at `WARN` or worse.
///
/// `#[tokio::test]` runs on a single-threaded runtime, so the thread-local
/// default installed here covers every span the drain emits.
struct CapturedLogs {
    buffer: Arc<Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

fn capture_logs() -> CapturedLogs {
    let buffer = Arc::<Mutex<Vec<u8>>>::default();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(CaptureWriter(Arc::clone(&buffer)))
            .with_max_level(tracing::Level::WARN)
            // No ANSI: the assertions below match on the rendered `url=...`
            // text, which colour codes would break up.
            .with_ansi(false)
            .finish(),
    );
    CapturedLogs {
        buffer,
        _guard: guard,
    }
}

impl CapturedLogs {
    /// The captured log output as text.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.buffer.lock().expect("log buffer")).to_string()
    }
}

/// Total `pending` rows summed across every per-registry queue topic.
async fn pending_across_registries(db: &db::Db) -> i64 {
    let mut total = 0;
    for registry in db::results::all_registries() {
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
async fn dry_run_counts_and_restores_the_queue() {
    // GIVEN one registry topic with an IP record and an AS record. The AS row
    // is inserted straight into the queue, bypassing `nro_queue`'s ASN filter,
    // so this also pins the dequeue's discard backstop.
    let ctx = db::testutil::fresh_db().await;
    let apnic = topic_for(&Registry::Apnic);
    db::queue::enqueue(
        &ctx.db,
        &apnic,
        "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A|e-stats",
        "apnic",
        None,
    )
    .await
    .expect("enqueue apnic ip");
    db::queue::enqueue(
        &ctx.db,
        &apnic,
        "apnic|AU|asn|1|1|20010920|assigned|e5|e-stats",
        "apnic",
        None,
    )
    .await
    .expect("enqueue apnic asn");

    let (client, store, geofeed) = build_clients();

    // WHEN drained in dry-run (no network, no stores)
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &dry_config(Registry::Apnic, None),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the counts reflect the fixture
    assert_eq!(stats.processed, 1);
    assert_eq!(stats.discarded_asn, 1);
    assert_eq!(stats.queried, 0);
    assert_eq!(stats.saved, 0);
    // AND a dry-run never counts a failure of any stage (it makes no requests
    // to fail)
    assert_eq!(stats.failed, 0);
    assert_eq!(stage_counts(&stats), (0, 0, 0, 0));
    // AND the queue is fully restored to pending (nothing consumed)
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&2));
    assert_eq!(counts.get(&db::queue::JobStatus::Done), None);
}

#[tokio::test]
async fn discarded_asn_row_is_finished_not_retried() {
    // GIVEN a topic holding only AS-number rows, inserted straight into the
    // queue to bypass `nro_queue`'s ASN filter (the backstop path), drained
    // for real rather than dry-run. No RDAP query is issued for an AS
    // number, so no mock server is needed — and none is wired up, so a query
    // attempt would surface as a failure rather than silently passing.
    let ctx = db::testutil::fresh_db().await;
    let apnic = topic_for(&Registry::Apnic);
    for payload in [
        "apnic|AU|asn|1|1|20010920|assigned|e5|e-stats",
        "apnic|AU|autnum|7|1|19930901|assigned|e6|e-stats",
    ] {
        db::queue::enqueue(&ctx.db, &apnic, payload, "apnic", None)
            .await
            .expect("enqueue asn");
    }

    let (client, store, geofeed) = build_clients();

    // WHEN drained with a real (non-dry-run) config
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN both rows are discarded and nothing else happened
    assert_eq!(stats.discarded_asn, 2);
    assert_eq!(stats.processed, 0);
    assert_eq!(stats.queried, 0);
    assert_eq!(stats.saved, 0);
    assert_eq!(stats.failed, 0);
    assert_eq!(stage_counts(&stats), (0, 0, 0, 0));
    // AND the rows are marked `done` — not left pending and not retried, which
    // is what an operator replaying old ASN rows by hand depends on.
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Done), Some(&2));
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), None);
}

#[tokio::test]
async fn max_items_releases_the_remainder() {
    // GIVEN two IP records in one registry topic and a run capped at one
    let ctx = db::testutil::fresh_db().await;
    let ripe = topic_for(&Registry::Ripencc);
    db::queue::enqueue(
        &ctx.db,
        &ripe,
        "ripencc|DE|ipv4|192.0.2.0|256|20110811|assigned|B|e-stats",
        "ripencc",
        None,
    )
    .await
    .expect("enqueue ripe 1");
    db::queue::enqueue(
        &ctx.db,
        &ripe,
        "ripencc|DE|ipv4|192.0.3.0|256|20110811|assigned|C|e-stats",
        "ripencc",
        None,
    )
    .await
    .expect("enqueue ripe 2");

    let (client, store, geofeed) = build_clients();

    // WHEN drained in dry-run capped at one item
    let stats = dequeue_all(
        &ctx.db,
        &ripe,
        &client,
        &store,
        &geofeed,
        &dry_config(Registry::Ripencc, Some(1)),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN only one was processed and both remain pending
    assert_eq!(stats.processed, 1);
    let counts = db::queue::count_by_status(&ctx.db, &ripe)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&2));
}

#[tokio::test]
#[ignore = "hits the live RDAP internet; run explicitly with `-- --ignored`"]
async fn real_query_stores_a_result() {
    // GIVEN a queue with one real, RDAP-resolvable address (APNIC 1.0.0.0)
    let ctx = db::testutil::fresh_db().await;
    let apnic = topic_for(&Registry::Apnic);
    db::queue::enqueue(
        &ctx.db,
        &apnic,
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
        registry: Registry::Apnic,
        stale_sweep: None,
        metrics: None,
    };

    // WHEN drained for real
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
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
    assert_eq!(stored.registry, Registry::Apnic);
}

#[tokio::test]
async fn graceful_shutdown_releases_unstarted_jobs() {
    // GIVEN one IP record in each of three registry topics
    let ctx = db::testutil::fresh_db().await;
    let regs = [Registry::Apnic, Registry::Arin, Registry::Ripencc];
    for (i, reg) in regs.iter().enumerate() {
        let payload = format!("{reg}|US|ipv4|2.0.0.{i}|4|20110811|assigned|X|e-stats");
        db::queue::enqueue(&ctx.db, &topic_for(reg), &payload, reg.as_ref(), None)
            .await
            .expect("enqueue");
    }

    let (client, store, geofeed) = build_clients();
    // ...run in serve mode (idle-poll set) so a worker would otherwise never return.
    // ...and request shutdown shortly after the run starts.
    let shutdown = Arc::new(Shutdown::new());
    let trigger = {
        let s = Arc::clone(&shutdown);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            s.trigger();
        })
    };

    // WHEN one worker per registry topic is spawned over the shared shutdown
    let mut handles = Vec::new();
    for reg in regs {
        let db = ctx.db.clone();
        let client = Arc::clone(&client);
        let store = Arc::clone(&store);
        let geofeed = Arc::clone(&geofeed);
        let shutdown = Arc::clone(&shutdown);
        let topic = topic_for(&reg);
        handles.push(tokio::spawn(async move {
            let mut config = dry_config(reg, None);
            config.idle_poll = Some(Duration::from_millis(50));
            dequeue_all(&db, &topic, &client, &store, &geofeed, &config, &shutdown).await
        }));
    }

    // ...and every worker is awaited under a timeout.
    for handle in handles {
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("worker should return after shutdown, not hang")
            .expect("worker task joined")
            .expect("no dequeue error");
    }

    // THEN the queue is fully restored to pending — every claimed-but-unstarted
    // row was released, none left running, across all registry topics.
    let mut running = 0;
    for reg in regs {
        let counts = db::queue::count_by_status(&ctx.db, &topic_for(&reg))
            .await
            .expect("counts");
        running += counts
            .get(&db::queue::JobStatus::Running)
            .copied()
            .unwrap_or(0);
    }
    assert_eq!(running, 0, "no row should be left running after shutdown");
    assert_eq!(pending_across_registries(&ctx.db).await, 3);
    trigger.await.expect("trigger task ran");
}

#[tokio::test]
async fn heartbeat_reports_idle_on_empty_queue() {
    // GIVEN a run row and an empty queue
    let ctx = db::testutil::fresh_db().await;
    let run_id = db::task_runs::start_run(&ctx.db, "nro-dequeue/apnic")
        .await
        .expect("start run");
    let (client, store, geofeed) = build_clients();
    let mut config = dry_config(Registry::Apnic, None);
    config.run_id = Some(run_id);

    // WHEN drained one-shot against the empty queue
    let stats = dequeue_all(
        &ctx.db,
        &topic_for(&Registry::Apnic),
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
    let run = db::task_runs::latest_run(&ctx.db, "nro-dequeue/apnic")
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, db::task_runs::TaskRunStatus::Idle);
}

#[tokio::test]
async fn heartbeat_reports_idle_after_draining() {
    // GIVEN a run row and one queued IP record
    let ctx = db::testutil::fresh_db().await;
    let run_id = db::task_runs::start_run(&ctx.db, "nro-dequeue/apnic")
        .await
        .expect("start run");
    let apnic = topic_for(&Registry::Apnic);
    db::queue::enqueue(
        &ctx.db,
        &apnic,
        "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A|e-stats",
        "apnic",
        None,
    )
    .await
    .expect("enqueue");
    let (client, store, geofeed) = build_clients();
    let mut config = dry_config(Registry::Apnic, None);
    config.run_id = Some(run_id);

    // WHEN drained one-shot in dry-run
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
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
    let run = db::task_runs::latest_run(&ctx.db, "nro-dequeue/apnic")
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, db::task_runs::TaskRunStatus::Idle);
    assert!(run.heartbeat_at >= run.started_at);
}

#[tokio::test]
async fn a_404_finishes_the_job_without_storing() {
    // GIVEN a mock RDAP server that answers 404, and a queue holding one
    // address from the network it claims to serve
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(404, r#"{"errorCode":404,"title":"Not Found"}"#.to_string()).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained for real
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the query ran, but nothing was stored and it is not counted as a
    // failure — a 404 is an answer, not an outage
    assert_eq!(stats.queried, 1);
    assert_eq!(stats.not_found, 1);
    assert_eq!(stats.saved, 0);
    assert_eq!(stats.failed, 0);
    // AND the job is done rather than requeued: retrying could not change it
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Done), Some(&1));
    // AND no result row was written for the address
    let addr: IpAddr = "1.0.0.0".parse().unwrap();
    assert!(
        db::results::get_rdap_result(&ctx.db, addr)
            .await
            .expect("get result")
            .is_none(),
        "a 404 must not store a result row"
    );
    // AND the warning that reports it names the RDAP query URL, which is the
    // only place a 404's URL surfaces (a done job keeps no `last_error`)
    let expected_url = format!("url=http://127.0.0.1:{port}/ip/1.0.0.0");
    let logged = logs.text();
    assert!(
        logged.contains(&expected_url),
        "the 404 warning should carry {expected_url}, got: {logged}"
    );
    // AND a 404 is an answer, not a failure, so no stage counter moves
    assert_eq!(
        stage_counts(&stats),
        (0, 0, 0, 0),
        "a 404 must not be attributed to any failure stage"
    );
}

#[tokio::test]
async fn a_rejected_rdap_status_fails_the_job_without_retrying() {
    // GIVEN a mock RDAP server that answers 401 (a permanent refusal:
    // every retry would get the same answer)
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(
        401,
        r#"{"errorCode":401,"title":"Unauthorized"}"#.to_string(),
    )
    .await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the failure is counted under the status stage and the permanent
    // subset, and nothing was stored
    assert_eq!(stats.queried, 1);
    assert_eq!(stats.saved, 0);
    assert_eq!(stage_counts(&stats), (0, 1, 0, 0));
    assert_eq!(stats.failed_permanent, 1);
    // AND the job is terminal `failed` after a single pass — no retry ladder
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Failed), Some(&1));
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), None);
    // AND the persisted error names the refused request
    let last_error = only_job_last_error(&ctx.db, &apnic)
        .await
        .expect("a failed job must record a last_error");
    let expected_url = format!("http://127.0.0.1:{port}/ip/1.0.0.0");
    assert!(
        last_error.contains(&expected_url),
        "last_error {last_error:?} should name {expected_url}"
    );
    // AND the rdap_errors row carries the `rejected` code, keyed to the
    // delegated block
    let rows = recorded_rdap_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1, "one rdap error recorded");
    assert_eq!(rows[0].kind, RdapErrorKind::Status);
    assert_eq!(
        rows[0].code, "rejected",
        "a permanent refusal must be recorded under the rejected code"
    );
    // AND the log says it is not retryable, at error level
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("not retryable"),
        "the rejection should be an error-level not-retryable line, got: {logged}"
    );
}

#[tokio::test]
async fn an_unparseable_rdap_body_fails_the_job_without_retrying() {
    // GIVEN a mock RDAP server that answers 200 with a body that is not a
    // valid RDAP document (a parse failure — permanent: the bytes will not
    // change between retries)
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(200, "<html>not rdap</html>".to_string()).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the failure is counted under the query stage and the permanent
    // subset, and nothing was stored
    assert_eq!(stage_counts(&stats), (1, 0, 0, 0));
    assert_eq!(stats.failed_permanent, 1);
    assert_eq!(stats.saved, 0);
    // AND the job is terminal `failed` after a single pass — no retry ladder
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Failed), Some(&1));
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), None);
    // AND the rdap_errors row records the parse failure
    assert_eq!(stats.rdap_error_rows, 1);
    let rows = recorded_rdap_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1, "one rdap error recorded");
    assert_eq!(rows[0].kind, RdapErrorKind::Parse);
    // AND the log says it is not retryable
    assert!(
        logs.text().contains("not retryable"),
        "the parse failure should be logged as not retryable, got: {}",
        logs.text()
    );
}

#[tokio::test]
async fn a_server_error_retries_and_records_the_query_url() {
    // GIVEN a mock RDAP server that answers 503 (a transient server failure)
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(
        503,
        r#"{"errorCode":503,"title":"Server Error"}"#.to_string(),
    )
    .await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.1").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once (attempt 1 of 2)
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN it failed rather than being stored as if it were good
    assert_eq!(stats.queried, 1);
    assert_eq!(stats.failed, 1);
    assert_eq!(stats.saved, 0);
    assert_eq!(stats.not_found, 0);
    // AND the row is back to pending for its retry
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&1));
    // AND the persisted failure names the exact RDAP query URL, so a dead job
    // can be reproduced by hand
    let last_error = only_job_last_error(&ctx.db, &apnic)
        .await
        .expect("a failed job must record a last_error");
    let expected_url = format!("http://127.0.0.1:{port}/ip/1.0.0.1");
    assert!(
        last_error.contains(&expected_url),
        "last_error {last_error:?} should name {expected_url}"
    );
    assert!(
        last_error.contains("503"),
        "last_error {last_error:?} should carry the HTTP status"
    );
    // AND the retry warning carries the same URL as a structured field
    let logged_url = format!("url={expected_url}");
    let logged = logs.text();
    assert!(
        logged.contains(&logged_url),
        "the retry warning should carry {logged_url}, got: {logged}"
    );
    // AND the failure is attributed to the status stage, not the query stage:
    // the request completed, the answer was simply not storable
    assert_eq!(stage_counts(&stats), (0, 1, 0, 0));
    assert!(
        logged.contains("stage=rdap_status"),
        "the retry warning should name the stage, got: {logged}"
    );
}

#[tokio::test]
async fn a_broken_geofeed_is_attributed_to_the_geofeed_stage() {
    // GIVEN a mock RDAP host whose answer advertises a geofeed that 503s
    // (a transient outage — the retryable kind of geofeed failure)
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap_with_broken_geofeed(503).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the RDAP query itself succeeded, so none of the RDAP-side counters
    // moved — a dead geofeed host must not look like a broken RIR — and the
    // whole failure belongs to the geofeed stage
    assert_eq!(stats.queried, 1);
    assert_eq!(stage_counts(&stats), (0, 0, 1, 0));
    assert_eq!(stats.failed, 1);
    // AND nothing was stored: the RDAP result and its geofeed are one atomic
    // unit, so a feed outage holds the good RDAP data back too
    assert_eq!(stats.saved, 0);
    let addr: IpAddr = "1.0.0.0".parse().unwrap();
    assert!(
        db::results::get_rdap_result(&ctx.db, addr)
            .await
            .expect("get result")
            .is_none(),
        "a geofeed failure must not store the result row"
    );
    // AND the row is requeued for its retry
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), Some(&1));
    // AND the persisted failure names the geofeed that could not be fetched
    let last_error = only_job_last_error(&ctx.db, &apnic)
        .await
        .expect("a failed job must record a last_error");
    let feed_url = format!("http://127.0.0.1:{port}/geo.csv");
    assert!(
        last_error.contains(&feed_url),
        "last_error {last_error:?} should name the geofeed {feed_url}"
    );
    // AND the log names the stage so the two failure kinds are separable
    let logged = logs.text();
    assert!(
        logged.contains("stage=geofeed"),
        "the retry warning should name the geofeed stage, got: {logged}"
    );
}

#[tokio::test]
async fn an_unreachable_rdap_host_is_attributed_to_the_rdap_stage() {
    // GIVEN a bootstrap store aimed at a port that was just released, so every
    // RDAP query is refused before any answer exists
    let ctx = db::testutil::fresh_db().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a free port");
    let port = listener.local_addr().expect("listener addr").port();
    drop(listener);
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the query never completed, so it is not counted as queried at all,
    // and the failure is the query stage rather than a status failure: nothing
    // came back to have a status
    assert_eq!(stats.queried, 0);
    assert_eq!(stage_counts(&stats), (1, 0, 0, 0));
    assert_eq!(stats.failed, 1);
    assert_eq!(stats.saved, 0);
    // AND the persisted failure names the RDAP URL that could not be reached
    let last_error = only_job_last_error(&ctx.db, &apnic)
        .await
        .expect("a failed job must record a last_error");
    let expected_url = format!("http://127.0.0.1:{port}/ip/1.0.0.0");
    assert!(
        last_error.contains(&expected_url),
        "last_error {last_error:?} should name {expected_url}"
    );
    // AND the log names the stage — with the trailing space so it is not
    // merely matching the `rdap_status` prefix
    let logged = logs.text();
    assert!(
        logged.contains("stage=rdap "),
        "the retry warning should name the rdap stage, got: {logged}"
    );
}

// --- drain-edge stale sweep ---------------------------------------------
//
// The sweep itself (guards, batching, cascade) is covered in `tests/stale.rs`.
// What is pinned here is the *trigger*: the worker sweeps on the
// productive-round -> empty-round edge, once per drain episode, and not at
// all under dry-run or a triggered shutdown.

use chrono::NaiveDate;
use db::nro::NewIpNetwork;
use task_bin::stale::SweepConfig;

/// Seed one delegation row for `registry` covering `network`, so the
/// sweep's `RegistryNotDelegated` guard passes.
async fn seed_delegation(db: &db::Db, registry: Registry, network: &str) {
    let mut tx = db.pool().begin().await.expect("begin");
    db::nro::upsert_ip_networks_tx(
        &mut tx,
        &[NewIpNetwork {
            registry,
            reg_id: Some("ORG-1".into()),
            network: network.parse().expect("network parses"),
            cc: Some("AU".into()),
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

/// Seed a stored result row for `addr` under `registry`.
async fn seed_result(db: &db::Db, addr: &str, registry: Registry) {
    let addr: IpAddr = addr.parse().expect("addr parses");
    db::results::upsert_rdap_result(db, addr, registry, None, None, "{}", None, None, None, None)
        .await
        .expect("seed result");
}

/// Whether a stored result row exists for `addr`.
async fn result_exists(db: &db::Db, addr: &str) -> bool {
    let addr: IpAddr = addr.parse().expect("addr parses");
    db::results::get_rdap_result(db, addr)
        .await
        .expect("get result")
        .is_some()
}

/// A sweep config that tolerates any stale share: the guards are pinned in
/// `tests/stale.rs`, so these tests exercise only the trigger.
fn tolerant_sweep() -> SweepConfig {
    SweepConfig {
        batch_size: 10,
        max_delete_ratio: 1.0,
        dry_run: false,
    }
}

/// A mock RDAP client + bootstrap store + geofeed client pointed at a
/// canned-status server, so a round is productive without the internet.
fn mock_stack(
    port: u16,
) -> (
    Arc<RdapClient>,
    Arc<MemoryBootstrapStore>,
    Arc<reqwest::Client>,
) {
    (
        mock_rdap_client(),
        Arc::new(mock_bootstrap_store(port)),
        Arc::new(reqwest::Client::new()),
    )
}

#[tokio::test]
async fn the_drain_edge_runs_the_stale_sweep() {
    // GIVEN a productive round (a 404 that finishes the job) and a stale
    // apnic result the delegation misses
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(404, r#"{"errorCode":404,"title":"Not Found"}"#.to_string()).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;
    seed_delegation(&ctx.db, Registry::Apnic, "1.0.0.0/24").await;
    seed_result(&ctx.db, "198.51.100.77", Registry::Apnic).await;

    let (client, store, geofeed) = mock_stack(port);
    let mut config = live_config(Registry::Apnic);
    // The 404 must go terminal so the queue actually empties
    config.max_attempts = 1;
    config.stale_sweep = Some(tolerant_sweep());

    // WHEN drained one-shot
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the round was productive, the edge fired the sweep, and the
    // stale row is gone
    assert_eq!(stats.processed, 1);
    assert_eq!(stats.stale_results_deleted, 1);
    assert_eq!(stats.stale_sweep_skips, 0);
    assert!(!result_exists(&ctx.db, "198.51.100.77").await);
}

#[tokio::test]
async fn a_queue_empty_from_the_start_never_sweeps() {
    // GIVEN a stale result and a delegation, but nothing ever queued (no
    // productive round to edge off)
    let ctx = db::testutil::fresh_db().await;
    let apnic = topic_for(&Registry::Apnic);
    seed_delegation(&ctx.db, Registry::Apnic, "1.0.0.0/24").await;
    seed_result(&ctx.db, "198.51.100.77", Registry::Apnic).await;

    let (client, store, geofeed) = build_clients();
    let mut config = live_config(Registry::Apnic);
    config.stale_sweep = Some(tolerant_sweep());

    // WHEN drained one-shot against the empty queue
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN no sweep ran and the stale row survives
    assert_eq!(stats.processed, 0);
    assert_eq!(stats.stale_results_deleted, 0);
    assert!(result_exists(&ctx.db, "198.51.100.77").await);
}

#[tokio::test]
async fn dry_run_suppresses_the_drain_edge_sweep() {
    // GIVEN a dry-run worker (which stores nothing) with the sweep enabled
    // and a stale row on hand
    let ctx = db::testutil::fresh_db().await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;
    seed_delegation(&ctx.db, Registry::Apnic, "1.0.0.0/24").await;
    seed_result(&ctx.db, "198.51.100.77", Registry::Apnic).await;

    let (client, store, geofeed) = build_clients();
    let mut config = dry_config(Registry::Apnic, None);
    config.stale_sweep = Some(tolerant_sweep());

    // WHEN drained one-shot in dry-run
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the round was productive but the sweep stood down: a dry-run
    // drain must not delete anything
    assert_eq!(stats.processed, 1);
    assert_eq!(stats.stale_results_deleted, 0);
    assert_eq!(stats.stale_sweep_skips, 0);
    assert!(result_exists(&ctx.db, "198.51.100.77").await);
}

#[tokio::test]
async fn a_triggered_shutdown_suppresses_the_drain_edge_sweep() {
    // GIVEN shutdown already requested, with work and a stale row queued
    let ctx = db::testutil::fresh_db().await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;
    seed_delegation(&ctx.db, Registry::Apnic, "1.0.0.0/24").await;
    seed_result(&ctx.db, "198.51.100.77", Registry::Apnic).await;

    let (client, store, geofeed) = build_clients();
    let mut config = dry_config(Registry::Apnic, None);
    // Not dry-run, so the only thing that can suppress the sweep is the
    // shutdown flag
    config.dry_run = false;
    config.stale_sweep = Some(tolerant_sweep());
    let shutdown = Shutdown::new();
    shutdown.trigger();

    // WHEN drained with shutdown already triggered
    let stats = dequeue_all(
        &ctx.db, &apnic, &client, &store, &geofeed, &config, &shutdown,
    )
    .await
    .expect("dequeue");

    // THEN the loop never claimed, and the stale row survives for the next
    // run's drain edge (or a `geofeed-purge` run)
    assert_eq!(stats.processed, 0);
    assert_eq!(stats.stale_results_deleted, 0);
    assert!(result_exists(&ctx.db, "198.51.100.77").await);
}

#[tokio::test]
async fn the_drain_edge_sweep_only_touches_the_workers_own_registry() {
    // GIVEN a productive arin round, a stale arin row, and a stale row under
    // a *different* registry the worker must not reach
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(404, r#"{"errorCode":404,"title":"Not Found"}"#.to_string()).await;
    let apnic = topic_for(&Registry::Arin);
    db::queue::enqueue(
        &ctx.db,
        &apnic,
        "arin|US|ipv4|192.0.2.5|256|20110811|assigned|A|e-stats",
        "arin",
        None,
    )
    .await
    .expect("enqueue arin job");
    seed_delegation(&ctx.db, Registry::Arin, "192.0.2.0/24").await;
    seed_delegation(&ctx.db, Registry::Ripencc, "198.51.100.0/24").await;
    seed_result(&ctx.db, "192.0.3.77", Registry::Arin).await;
    seed_result(&ctx.db, "198.51.101.77", Registry::Ripencc).await;

    let (client, store, geofeed) = mock_stack(port);
    let mut config = live_config(Registry::Arin);
    config.max_attempts = 1;
    config.stale_sweep = Some(tolerant_sweep());

    // WHEN the arin worker drains
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN only the worker's own registry was swept: the arin row went, the
    // ripe row survives for ripe's own worker
    assert_eq!(stats.stale_results_deleted, 1);
    assert!(!result_exists(&ctx.db, "192.0.3.77").await);
    assert!(result_exists(&ctx.db, "198.51.101.77").await);
}

#[tokio::test]
async fn the_drain_edge_sweeps_once_per_drain_episode_not_per_idle_poll() {
    // GIVEN a serve-mode worker that polls idle repeatedly after draining,
    // with the sweep configured to *skip* (no delegations at all), so the
    // skip counter counts how many times the sweep actually ran
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(404, r#"{"errorCode":404,"title":"Not Found"}"#.to_string()).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let (client, store, geofeed) = mock_stack(port);
    let mut config = live_config(Registry::Apnic);
    config.max_attempts = 1;
    config.idle_poll = Some(Duration::from_millis(20));
    config.stale_sweep = Some(tolerant_sweep());

    let shutdown = Arc::new(Shutdown::new());
    let trigger = {
        let s = Arc::clone(&shutdown);
        tokio::spawn(async move {
            // Long enough for the productive round and several idle polls
            tokio::time::sleep(Duration::from_millis(150)).await;
            s.trigger();
        })
    };
    let db = ctx.db.clone();
    let worker = {
        let client = Arc::clone(&client);
        let store = Arc::clone(&store);
        let geofeed = Arc::clone(&geofeed);
        let shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            dequeue_all(&db, &apnic, &client, &store, &geofeed, &config, &shutdown).await
        })
    };

    // WHEN the worker drains, idles, and is then shut down
    let stats = tokio::time::timeout(Duration::from_secs(15), worker)
        .await
        .expect("worker should return after shutdown")
        .expect("worker joined")
        .expect("no dequeue error");
    trigger.await.expect("trigger joined");

    // THEN it did work, idled through several rounds, and swept exactly
    // once — the skip counter is the sweep's invocation count
    assert!(stats.processed >= 1, "the worker should have drained a job");
    assert_eq!(
        stats.stale_sweep_skips, 1,
        "one sweep per drain episode, not one per idle poll"
    );
}

// ---- hourly dequeue-rate metrics ----------------------------------------

/// Every hourly row held for a registry, so a test can assert the worker
/// wrote one — or none — without pinning the bucket value.
async fn metric_rows(db: &db::Db, registry: Registry) -> Vec<db::metrics::HourlyMetric> {
    db::metrics::recent(db, registry, 24 * 365)
        .await
        .expect("recent metrics")
}

/// Drain one queued address against a 404 mock with the given metrics setting,
/// returning the run stats and the hour buckets bracketing the run.
async fn drain_one_with_metrics(
    ctx: &db::testutil::TestDb,
    metrics: Option<MetricsConfig>,
) -> (
    DequeueStats,
    chrono::DateTime<chrono::Utc>,
    chrono::DateTime<chrono::Utc>,
) {
    let port = spawn_mock_rdap(404, r#"{"errorCode":404,"title":"Not Found"}"#.to_string()).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    let mut config = live_config(Registry::Apnic);
    config.metrics = metrics;

    let before = db::metrics::hour_bucket(chrono::Utc::now());
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");
    let after = db::metrics::hour_bucket(chrono::Utc::now());
    (stats, before, after)
}

#[tokio::test]
async fn a_live_run_records_the_hour_it_stood_in() {
    // GIVEN a live drain with metrics switched on
    let ctx = db::testutil::fresh_db().await;
    let (stats, before, after) =
        drain_one_with_metrics(&ctx, Some(MetricsConfig { keep_days: 7 })).await;
    assert_eq!(stats.processed, 1);
    assert_eq!(stats.not_found, 1);

    // THEN the exit path force-closed the partial hour, because the clock
    // never crossed a boundary for it to close on its own
    let rows = metric_rows(&ctx.db, Registry::Apnic).await;
    assert_eq!(rows.len(), 1, "one row for the current hour");
    let row = &rows[0];
    assert!(
        row.bucket == before || row.bucket == after,
        "the row should be the hour the run stood in, got {}",
        row.bucket
    );
    // AND it carries the work the run did
    assert_eq!(row.processed, 1);
    assert_eq!(row.not_found, 1);
    assert_eq!(row.saved, 0);
    assert_eq!(row.failed, 0);
    // AND the rate columns record what the worker had configured, so the
    // actual-vs-configured comparison is possible from the row alone
    assert_eq!(
        row.requests_per_min,
        Some(live_config(Registry::Apnic).requests_per_min as i32)
    );
    assert_eq!(row.burst, Some(live_config(Registry::Apnic).burst as i32));
}

#[tokio::test]
async fn a_dry_run_records_no_hourly_metrics() {
    // GIVEN a dry-run drain with metrics switched on
    let ctx = db::testutil::fresh_db().await;
    let ripe = topic_for(&Registry::Ripencc);
    db::queue::enqueue(
        &ctx.db,
        &ripe,
        "ripencc|DE|ipv4|192.0.2.0|256|20110811|assigned|B|e-stats",
        "ripencc",
        None,
    )
    .await
    .expect("enqueue");

    let (client, store, geofeed) = build_clients();
    let mut config = dry_config(Registry::Ripencc, None);
    config.metrics = Some(MetricsConfig { keep_days: 7 });

    // WHEN the queue is drained in dry-run
    let stats = dequeue_all(
        &ctx.db,
        &ripe,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");
    assert_eq!(stats.processed, 1, "the dry run still counted the record");

    // THEN nothing landed in the metrics table: a dry run writes nothing
    assert!(
        metric_rows(&ctx.db, Registry::Ripencc).await.is_empty(),
        "a dry run must not write hourly metrics"
    );
}

#[tokio::test]
async fn metrics_disabled_writes_no_rows() {
    // GIVEN the same live drain but metrics left off (the default test config)
    let ctx = db::testutil::fresh_db().await;
    let (stats, _before, _after) = drain_one_with_metrics(&ctx, None).await;
    assert_eq!(stats.processed, 1, "the drain itself still happened");

    // THEN no hourly row was written
    assert!(metric_rows(&ctx.db, Registry::Apnic).await.is_empty());
}

// --- geofeed error recording ------------------------------------------
//
// The dequeue persists every geofeed problem (fetch failures, file-level
// parse failures, dropped lines, repair warnings) to `geofeed_errors`,
// keyed by the RDAP query network so a later lookup finds them by
// containment of any IP in that network. These tests pin what lands in
// the table for each failure shape, and that the replace-per-address
// semantics clear the slate on a clean re-run.

use db::geofeed_errors::{self, GeofeedErrorKind, GeofeedErrorSeverity};
use db::rdap_errors::{self, RdapErrorKind, RdapErrorSeverity};

/// Read every `rdap_errors` row whose delegated network contains `addr`.
async fn recorded_rdap_errors(db: &db::Db, addr: &str) -> Vec<rdap_errors::RdapErrorRow> {
    let addr: IpAddr = addr.parse().expect("addr parses");
    rdap_errors::find_containing(db, addr)
        .await
        .expect("find containing rdap errors")
}

/// A mock RDAP host whose advertised geofeed serves bytes from a shared,
/// swappable buffer: `/ip/…` gets the canned `ip network` answer
/// advertising `http://127.0.0.1:<port>/geo.csv` (network
/// `1.0.0.0–1.0.0.255`), and anything else gets the buffer's current
/// bytes with status 200. Swapping the buffer between drains lets one
/// address be replayed against a different feed.
async fn spawn_mock_rdap_with_geofeed_body(body: Arc<Mutex<Vec<u8>>>) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock rdap+geofeed bind");
    let port = listener
        .local_addr()
        .expect("mock rdap+geofeed addr")
        .port();
    let rdap_body = format!(
        r#"{{"objectClassName":"ip network","handle":"TEST-NET","startAddress":"1.0.0.0","endAddress":"1.0.0.255","ipVersion":"v4","links":[{{"rel":"self","href":"http://127.0.0.1:{port}/ip/1.0.0.0","type":"application/rdap+json"}},{{"rel":"geofeed","href":"http://127.0.0.1:{port}/geo.csv","type":"application/geofeed+csv"}}]}}"#
    );
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            // Read until the request line's terminator (same discipline as
            // the broken-geofeed mock: a partial first read must not
            // misroute the RDAP query into the feed branch).
            let mut head = Vec::new();
            let mut chunk = [0u8; 4096];
            while !head.windows(2).any(|w| w == b"\r\n") {
                let read = sock.read(&mut chunk).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&chunk[..read]);
            }
            let text = String::from_utf8_lossy(&head);
            let path = text.split_whitespace().nth(1).unwrap_or("");
            let (body_bytes, ctype) = if path.starts_with("/ip/") {
                (rdap_body.as_bytes().to_vec(), "application/rdap+json")
            } else {
                (body.lock().expect("feed buffer").clone(), "text/csv")
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body_bytes.len()
            );
            let mut response = header.into_bytes();
            response.extend_from_slice(&body_bytes);
            let _ = sock.write_all(&response).await;
            let _ = sock.shutdown().await;
        }
    });
    port
}

/// The errors recorded for `addr`, read back by containment.
async fn recorded_errors(db: &db::Db, addr: &str) -> Vec<geofeed_errors::GeofeedErrorRow> {
    let addr: IpAddr = addr.parse().expect("addr parses");
    geofeed_errors::find_containing(db, addr)
        .await
        .expect("find containing")
}

#[tokio::test]
async fn a_gone_geofeed_fails_permanently_and_records_a_fetch_error_row() {
    // GIVEN a mock RDAP host whose advertised geofeed 404s (the file is
    // gone — a permanent condition, not a transient outage)
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap_with_broken_geofeed(404).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the failure is permanent: the job goes terminal `failed` with no
    // retry consumed, and the permanent counter moved beside the stage total
    assert_eq!(stats.geofeed_failed, 1);
    assert_eq!(stats.failed_permanent, 1);
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Failed), Some(&1));
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), None);
    // AND the log says it is not retryable
    assert!(
        logs.text().contains("not retryable"),
        "the permanent failure should be logged as not retryable, got: {}",
        logs.text()
    );
    // AND the fetch failure is recorded as a fetch-kind error even
    // though no result row was stored
    assert_eq!(stats.saved, 0);
    let rows = recorded_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1, "one fetch error recorded");
    let row = &rows[0];
    assert_eq!(row.kind, GeofeedErrorKind::Fetch);
    assert_eq!(row.severity, GeofeedErrorSeverity::Error);
    assert_eq!(row.code, "not_found");
    assert_eq!(row.rdap_result_address.to_string(), "1.0.0.0");
    assert_eq!(row.registry, Registry::Apnic);
    // AND the lookup key is the RDAP query network, not the queried
    // address: 1.0.0.5 is inside 1.0.0.0–1.0.0.255
    assert_eq!(row.query_start.to_string(), "1.0.0.0");
    assert_eq!(row.query_end.to_string(), "1.0.0.255");
    assert!(
        row.href
            .contains(&format!("http://127.0.0.1:{port}/geo.csv"))
    );
    assert!(
        row.detail.contains("404"),
        "detail {0} names the status",
        row.detail
    );
    assert_eq!(stats.geofeed_error_rows, 1);
}

#[tokio::test]
async fn a_rejected_geofeed_fails_the_job_without_retrying() {
    // GIVEN a mock RDAP host whose advertised geofeed answers 403 (a
    // permanent refusal — the same set the RDAP query applies)
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap_with_broken_geofeed(403).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the failure is permanent: terminal `failed` after a single pass,
    // counted under the geofeed stage and the permanent subset
    assert_eq!(stats.geofeed_failed, 1);
    assert_eq!(stats.failed_permanent, 1);
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Failed), Some(&1));
    assert_eq!(counts.get(&db::queue::JobStatus::Pending), None);
    // AND the fetch error row records the refusal under the `rejected`
    // code, matching the RDAP status path's vocabulary
    let rows = recorded_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1, "one fetch error recorded");
    assert_eq!(rows[0].kind, GeofeedErrorKind::Fetch);
    assert_eq!(rows[0].code, "rejected");
    assert!(rows[0].detail.contains("403"), "detail names the status");
    // AND the log says it is not retryable
    assert!(
        logs.text().contains("not retryable"),
        "the refusal should be logged as not retryable, got: {}",
        logs.text()
    );
}

#[tokio::test]
async fn a_feed_with_bad_lines_records_field_errors_and_repair_warnings() {
    // GIVEN a feed whose first line needs a repair and whose second line
    // has an invalid country code
    let ctx = db::testutil::fresh_db().await;
    let feed = Arc::new(Mutex::new(
        b"1.0.0.0/24,US,US_CA,,\n203.0.113.0/24,X,,,\n".to_vec(),
    ));
    let port = spawn_mock_rdap_with_geofeed_body(Arc::clone(&feed)).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the item stored (the feed is still a geofeed) and both
    // problems landed: the dropped line as an error, the repair as a
    // warning
    assert_eq!(stats.saved, 1);
    let rows = recorded_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 2, "one error + one warning, got {rows:?}");
    let field_err = rows
        .iter()
        .find(|r| r.code == "field_invalid")
        .expect("field_invalid row");
    assert_eq!(field_err.kind, GeofeedErrorKind::Parse);
    assert_eq!(field_err.severity, GeofeedErrorSeverity::Error);
    assert_eq!(field_err.line_number, Some(2));
    assert_eq!(field_err.field.as_deref(), Some("alpha2code"));
    assert_eq!(field_err.value.as_deref(), Some("X"));
    let warn = rows
        .iter()
        .find(|r| r.code == "region_underscore_separator")
        .expect("repair warning row");
    assert_eq!(warn.severity, GeofeedErrorSeverity::Warning);
    assert_eq!(warn.line_number, Some(1));
    assert_eq!(warn.value.as_deref(), Some("US_CA"));
    assert_eq!(stats.geofeed_error_rows, 2);
}

#[tokio::test]
async fn an_unfixable_region_is_stored_as_unknown_subdivision_with_a_warning() {
    // GIVEN a feed whose only line has an unfixable region but a valid
    // country
    let ctx = db::testutil::fresh_db().await;
    let feed = Arc::new(Mutex::new(b"1.0.0.0/24,US,NOTAREGION,,\n".to_vec()));
    let port = spawn_mock_rdap_with_geofeed_body(Arc::clone(&feed)).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the line was recovered as the country with an unknown
    // subdivision, flagged repaired
    assert_eq!(stats.saved, 1);
    assert_eq!(stats.geofeed_lines_recovered, 1);
    let entries = db::geofeed::find_containing(&ctx.db, "1.0.0.5/32".parse().unwrap())
        .await
        .expect("find containing entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].region.as_deref(), Some("US-ZZ"));
    assert!(entries[0].repaired);

    // AND the repair was recorded as the only error row, carrying the raw
    // value
    let rows = recorded_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1, "one warning, got {rows:?}");
    let warn = rows
        .iter()
        .find(|r| r.code == "region_unknown_subdivision")
        .expect("repair warning row");
    assert_eq!(warn.severity, GeofeedErrorSeverity::Warning);
    assert_eq!(warn.line_number, Some(1));
    assert_eq!(warn.value.as_deref(), Some("NOTAREGION"));
    assert_eq!(stats.geofeed_error_rows, 1);
}

#[tokio::test]
async fn a_range_prefix_line_stores_one_row_per_cidr() {
    // GIVEN a feed whose line declares a range that decomposes into four
    // CIDR blocks
    let ctx = db::testutil::fresh_db().await;
    let feed = Arc::new(Mutex::new(b"1.0.0.1 - 1.0.0.6,US,,,\n".to_vec()));
    let port = spawn_mock_rdap_with_geofeed_body(Arc::clone(&feed)).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the one line produced four rows, all repaired, sharing line 1
    assert_eq!(stats.saved, 1);
    assert_eq!(stats.geofeed_lines_recovered, 1);
    assert_eq!(stats.geofeed_entries_synthesized, 3);
    for cidr in ["1.0.0.1/32", "1.0.0.2/31", "1.0.0.4/31", "1.0.0.6/32"] {
        let want: ipnet::IpNet = cidr.parse().unwrap();
        let rows = db::geofeed::find_containing(&ctx.db, want)
            .await
            .expect("find containing entries");
        let row = rows
            .iter()
            .find(|r| r.prefix == want)
            .unwrap_or_else(|| panic!("{cidr} row missing"));
        assert!(row.repaired, "{cidr} should be repaired");
        assert_eq!(row.line_number, 1);
    }

    // AND the decomposition is recorded as one warning row
    let rows = recorded_errors(&ctx.db, "1.0.0.5").await;
    let warn = rows
        .iter()
        .find(|r| r.code == "ip_range_to_cidr")
        .expect("range repair warning row");
    assert_eq!(warn.severity, GeofeedErrorSeverity::Warning);
    assert_eq!(warn.line_number, Some(1));
    assert_eq!(warn.value.as_deref(), Some("1.0.0.1 - 1.0.0.6"));
}

#[tokio::test]
async fn synthetic_rows_are_classified_independently() {
    // GIVEN a range that straddles the queried network (1.0.0.0/24):
    // the first block is the network itself, the second spills outside
    let ctx = db::testutil::fresh_db().await;
    let feed = Arc::new(Mutex::new(b"1.0.0.0 - 1.0.1.0,US,,,\n".to_vec()));
    let port = spawn_mock_rdap_with_geofeed_body(Arc::clone(&feed)).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the two rows carry independent claims: the /24 is contained,
    // the spilling /32 is overclaimed (extras do not inherit the first
    // block's claim)
    assert_eq!(stats.geofeed_entries_synthesized, 1);
    let inside = db::geofeed::find_containing(&ctx.db, "1.0.0.5/32".parse().unwrap())
        .await
        .expect("find containing")
        .into_iter()
        .find(|r| r.prefix == "1.0.0.0/24".parse::<ipnet::IpNet>().unwrap())
        .expect("the /24 row");
    assert_eq!(inside.claim, db::geofeed::GeofeedClaim::Contained);
    let spill = db::geofeed::find_containing(&ctx.db, "1.0.1.0/32".parse().unwrap())
        .await
        .expect("find containing")
        .into_iter()
        .find(|r| r.prefix == "1.0.1.0/32".parse::<ipnet::IpNet>().unwrap())
        .expect("the spilling /32 row");
    assert_eq!(spill.claim, db::geofeed::GeofeedClaim::Overclaimed);
}

#[tokio::test]
async fn a_clean_re_run_clears_recorded_errors() {
    // GIVEN an address whose first feed had a bad line (errors recorded)
    let ctx = db::testutil::fresh_db().await;
    let feed = Arc::new(Mutex::new(
        b"1.0.0.0/24,US,US_CA,,\n203.0.113.0/24,X,,,\n".to_vec(),
    ));
    let port = spawn_mock_rdap_with_geofeed_body(Arc::clone(&feed)).await;
    let apnic = topic_for(&Registry::Apnic);
    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let config = live_config(Registry::Apnic);

    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;
    dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("first drain");
    assert_eq!(recorded_errors(&ctx.db, "1.0.0.5").await.len(), 2);

    // WHEN the feed is fixed and the address is processed again
    *feed.lock().expect("feed buffer") = b"1.0.0.0/24,US,,,\n".to_vec();
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("second drain");

    // THEN the clean verdict replaced the old errors: nothing is recorded
    // against the address anymore
    assert_eq!(stats.saved, 1);
    assert_eq!(stats.geofeed_error_rows, 0);
    assert!(recorded_errors(&ctx.db, "1.0.0.5").await.is_empty());
}

#[tokio::test]
async fn a_non_utf8_feed_records_a_not_utf8_error() {
    // GIVEN a feed whose bytes are not valid UTF-8
    let ctx = db::testutil::fresh_db().await;
    let feed = Arc::new(Mutex::new(vec![0xFFu8, 0xFE, 0x41, 0x00, 0xC3]));
    let port = spawn_mock_rdap_with_geofeed_body(Arc::clone(&feed)).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the file-level failure is recorded as a parse error and the
    // RDAP result is still stored — just without the unusable CSV
    assert_eq!(stats.saved, 1);
    assert_eq!(stats.geofeeds_invalid, 1);
    let addr: IpAddr = "1.0.0.0".parse().unwrap();
    let stored = db::results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get result")
        .expect("rdap result stored");
    assert!(
        stored.geofeed_csv.is_none(),
        "the unusable CSV must not be stored"
    );
    let rows = recorded_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].code, "not_utf8");
    assert_eq!(rows[0].kind, GeofeedErrorKind::Parse);
    assert_eq!(rows[0].severity, GeofeedErrorSeverity::Error);
    assert_eq!(stats.geofeed_error_rows, 1);
    // AND the item fails permanently: terminal `failed` after a single
    // pass, counted under the geofeed stage and the permanent subset
    assert_eq!(stats.geofeed_failed, 1);
    assert_eq!(stats.failed_permanent, 1);
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Failed), Some(&1));
    assert_eq!(counts.get(&db::queue::JobStatus::Done), None);
    assert!(
        logs.text().contains("not retryable"),
        "the invalid feed should be logged as not retryable, got: {}",
        logs.text()
    );
}

#[tokio::test]
async fn a_feed_with_no_parseable_lines_fails_permanently() {
    // GIVEN a feed that is valid UTF-8 but has no line that parses into a
    // geofeed entry
    let ctx = db::testutil::fresh_db().await;
    let feed = Arc::new(Mutex::new(b"not,a,geofeed\n???\n".to_vec()));
    let port = spawn_mock_rdap_with_geofeed_body(Arc::clone(&feed)).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());
    let logs = capture_logs();

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the RDAP result is stored without the rejected CSV, and the
    // rejection is recorded as a `no_valid_entries` parse error
    assert_eq!(stats.saved, 1);
    assert_eq!(stats.geofeeds_invalid, 1);
    let addr: IpAddr = "1.0.0.0".parse().unwrap();
    let stored = db::results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get result")
        .expect("rdap result stored");
    assert!(
        stored.geofeed_csv.is_none(),
        "the rejected CSV must not be stored"
    );
    let rows = recorded_errors(&ctx.db, "1.0.0.5").await;
    // The per-line field failures ride along with the file-level summary,
    // so assert the summary is present rather than pinning the exact count.
    let summary = rows
        .iter()
        .find(|r| r.code == "no_valid_entries")
        .expect("a no_valid_entries summary row is recorded");
    assert_eq!(summary.kind, GeofeedErrorKind::Parse);
    assert_eq!(summary.severity, GeofeedErrorSeverity::Error);
    assert!(
        rows.iter()
            .any(|r| r.code == "field_invalid" && r.field.as_deref() == Some("ip_prefix")),
        "the per-line prefix failures are recorded too: {rows:?}"
    );
    // AND the item fails permanently: terminal `failed` after a single
    // pass, counted under the geofeed stage and the permanent subset
    assert_eq!(stats.geofeed_failed, 1);
    assert_eq!(stats.failed_permanent, 1);
    let counts = db::queue::count_by_status(&ctx.db, &apnic)
        .await
        .expect("counts");
    assert_eq!(counts.get(&db::queue::JobStatus::Failed), Some(&1));
    assert_eq!(counts.get(&db::queue::JobStatus::Done), None);
    assert!(
        logs.text().contains("not retryable"),
        "the invalid feed should be logged as not retryable, got: {}",
        logs.text()
    );
}

// --- RDAP-query problem store (rdap_errors) -----------------------------
//
// The dequeue queries only the record's start address, but an RDAP-query
// failure is a property of the whole delegated block. These tests pin that
// each RDAP failure shape records a row keyed to the delegated network
// (1.0.0.0–1.0.0.255 for the `|256|` payload), so an interior IP finds
// it, and that a recovered query clears the verdict.

#[tokio::test]
async fn a_404_records_an_rdap_error_row() {
    // GIVEN a mock RDAP server that answers 404 for a delegated block
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(404, r#"{"errorCode":404,"title":"Not Found"}"#.to_string()).await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the 404 is recorded as an RDAP-query status error, keyed to the
    // delegated block so an interior IP (1.0.0.5) finds it
    assert_eq!(stats.rdap_error_rows, 1);
    let rows = recorded_rdap_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(
        rows.len(),
        1,
        "one rdap error recorded, found by an interior IP"
    );
    let row = &rows[0];
    assert_eq!(row.kind, RdapErrorKind::Status);
    assert_eq!(row.severity, RdapErrorSeverity::Error);
    assert_eq!(row.code, "not_found");
    assert_eq!(row.rdap_result_address.to_string(), "1.0.0.0");
    assert_eq!(row.registry, Registry::Apnic);
    // AND the lookup key is the delegated block, not the queried address
    assert_eq!(row.query_start.to_string(), "1.0.0.0");
    assert_eq!(row.query_end.to_string(), "1.0.0.255");
    assert!(
        row.detail.contains("404"),
        "detail {} names the status",
        row.detail
    );
}

#[tokio::test]
async fn a_server_error_records_an_rdap_error_row() {
    // GIVEN a mock RDAP server that answers 503 (a retryable outage)
    let ctx = db::testutil::fresh_db().await;
    let port = spawn_mock_rdap(
        503,
        r#"{"errorCode":503,"title":"Server Error"}"#.to_string(),
    )
    .await;
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.1").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the retryable status is recorded as an RDAP-query status error
    assert_eq!(stats.rdap_error_rows, 1);
    let rows = recorded_rdap_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.kind, RdapErrorKind::Status);
    assert_eq!(row.code, "http_status");
    assert!(
        row.detail.contains("503"),
        "detail {} names the status",
        row.detail
    );
}

#[tokio::test]
async fn an_unreachable_host_records_a_transport_rdap_error_row() {
    // GIVEN a bootstrap store aimed at a released port (connection refused)
    let ctx = db::testutil::fresh_db().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a free port");
    let port = listener.local_addr().expect("listener addr").port();
    drop(listener);
    let apnic = topic_for(&Registry::Apnic);
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;

    let client = mock_rdap_client();
    let store = Arc::new(mock_bootstrap_store(port));
    let geofeed = Arc::new(reqwest::Client::new());

    // WHEN the queue is drained once
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &store,
        &geofeed,
        &live_config(Registry::Apnic),
        &Shutdown::new(),
    )
    .await
    .expect("dequeue");

    // THEN the unreachable host is recorded as a transport error, keyed to
    // the delegated block
    assert_eq!(stats.rdap_error_rows, 1);
    let rows = recorded_rdap_errors(&ctx.db, "1.0.0.5").await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.kind, RdapErrorKind::Transport);
    assert_eq!(row.code, "transport");
    assert_eq!(row.query_start.to_string(), "1.0.0.0");
    assert_eq!(row.query_end.to_string(), "1.0.0.255");
}

#[tokio::test]
async fn a_successful_query_clears_rdap_errors() {
    // GIVEN an address whose first query 404s (recording an rdap error)
    let ctx = db::testutil::fresh_db().await;
    let bad_port =
        spawn_mock_rdap(404, r#"{"errorCode":404,"title":"Not Found"}"#.to_string()).await;
    let apnic = topic_for(&Registry::Apnic);
    let client = mock_rdap_client();
    let geofeed = Arc::new(reqwest::Client::new());
    let config = live_config(Registry::Apnic);

    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;
    let bad_store = Arc::new(mock_bootstrap_store(bad_port));
    dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &bad_store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("first drain");
    assert_eq!(recorded_rdap_errors(&ctx.db, "1.0.0.5").await.len(), 1);

    // WHEN the same address is queried against a healthy RDAP host (200,
    // no geofeed — a clean storable answer)
    let good_body = r#"{"objectClassName":"ip network","handle":"TEST-NET","startAddress":"1.0.0.0","endAddress":"1.0.0.255","ipVersion":"v4","links":[{"rel":"self","href":"http://127.0.0.1/ip/1.0.0.0","type":"application/rdap+json"}]}"#;
    let good_port = spawn_mock_rdap(200, good_body.to_string()).await;
    let good_store = Arc::new(mock_bootstrap_store(good_port));
    enqueue_apnic_ipv4(&ctx.db, &apnic, "1.0.0.0").await;
    let stats = dequeue_all(
        &ctx.db,
        &apnic,
        &client,
        &good_store,
        &geofeed,
        &config,
        &Shutdown::new(),
    )
    .await
    .expect("second drain");

    // THEN the successful query stored the result and cleared the rdap error
    assert_eq!(stats.saved, 1);
    assert!(
        recorded_rdap_errors(&ctx.db, "1.0.0.5").await.is_empty(),
        "a recovered query must clear the recorded rdap error"
    );
}
