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
use task_bin::nro_dequeue::{DequeueConfig, DequeueStats, dequeue_all};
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

/// A real (non-dry-run) config for the mock-backed tests: fast rate, short
/// lease, two attempts so one failure requeues instead of going terminal.
fn live_config() -> DequeueConfig {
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
        &dry_config(None),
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
        &live_config(),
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
        &dry_config(Some(1)),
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
            let mut config = dry_config(None);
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
    let mut config = dry_config(None);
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
    let mut config = dry_config(None);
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
        &live_config(),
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
        &live_config(),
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
    // GIVEN a mock RDAP host whose answer advertises a geofeed that 404s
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
        &live_config(),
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
        &live_config(),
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
