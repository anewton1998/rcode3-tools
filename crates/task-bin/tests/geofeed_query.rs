//! Integration tests for the `geofeed-query` bypass path: the shared
//! `process_ip` core driven with `job_id = None` against a mock RDAP host
//! and a real Postgres (testcontainers). The assertions focus on what the
//! bypass changes — no queue provenance on the stored rows — while the
//! geofeed processing itself is the dequeue's, unchanged.

use std::net::IpAddr;

use db::results::Registry;
use icann_rdap_client::http::Client as RdapClient;
use icann_rdap_client::iana::BootstrapStore;
use icann_rdap_client::prelude::{ClientConfig, MemoryBootstrapStore, create_client};
use icann_rdap_common::httpdata::HttpData;
use icann_rdap_common::iana::{IanaRegistry, IanaRegistryType, RdapBootstrapRegistry};
use task_bin::nro_dequeue::{DequeueStats, HostRateLimiter, ItemFailure, ItemOutcome, process_ip};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A mock that routes by request path: `/ip/*` gets the RDAP answer
/// (`rdap_status` + `rdap_body(port)`), anything else — the geofeed
/// download — gets `geofeed_status`/`geofeed_body`. One listener stands in
/// for both hosts; the body builder sees the bound port so the advertised
/// geofeed href points back at the same mock.
async fn spawn_mock<F>(
    rdap_status: u16,
    rdap_body: F,
    geofeed_status: u16,
    geofeed_body: String,
) -> u16
where
    F: Fn(u16) -> String + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock bind");
    let port = listener.local_addr().expect("mock addr").port();
    let rdap_body = rdap_body(port);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            // Read until the request line's terminator: a single read can be
            // partial, and a truncated path would misroute the query. Only
            // GETs are served (RDAP lookups and the geofeed download), so
            // the request body is intentionally never read.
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
            let (status, body) = if path.starts_with("/ip/") {
                (rdap_status, rdap_body.clone())
            } else {
                (geofeed_status, geofeed_body.clone())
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

/// An RDAP network body for `1.0.0.0/24` advertising a geofeed on the mock.
fn rdap_network_with_geofeed(port: u16) -> String {
    format!(
        r#"{{"objectClassName":"ip network","handle":"TEST-NET","startAddress":"1.0.0.0","endAddress":"1.0.0.255","ipVersion":"v4","links":[{{"rel":"self","href":"http://127.0.0.1:{port}/ip/1.0.0.0","type":"application/rdap+json"}},{{"rel":"geofeed","href":"http://127.0.0.1:{port}/geo.csv","type":"application/geofeed+csv"}}]}}"#
    )
}

/// An RDAP network body with no geofeed link.
fn rdap_network_without_geofeed(port: u16) -> String {
    format!(
        r#"{{"objectClassName":"ip network","handle":"TEST-NET","startAddress":"1.0.0.0","endAddress":"1.0.0.255","ipVersion":"v4","links":[{{"rel":"self","href":"http://127.0.0.1:{port}/ip/1.0.0.0","type":"application/rdap+json"}}]}}"#
    )
}

/// Seed the bootstrap store so `1.0.0.0/24` resolves to the mock.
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

/// The clients a bypass run uses (plain HTTP tolerated for the mock).
fn mock_clients() -> (RdapClient, reqwest::Client, HostRateLimiter) {
    let config = ClientConfig::builder().https_only(false).build();
    (
        create_client(&config).expect("rdap client"),
        reqwest::Client::new(),
        HostRateLimiter::new(6_000, 10).expect("limiter"),
    )
}

/// Drive `process_ip` the way `geofeed-query` does: no job id, the prefix's
/// network as the queried address, its broadcast as the delegated end.
async fn bypass(
    db: &db::Db,
    store: &MemoryBootstrapStore,
    rdap: &RdapClient,
    geofeed: &reqwest::Client,
    limiter: &HostRateLimiter,
    stats: &mut DequeueStats,
) -> Result<ItemOutcome, ItemFailure> {
    let addr: IpAddr = "1.0.0.0".parse().expect("addr");
    let delegated = (addr, "1.0.0.255".parse::<IpAddr>().expect("end"));
    process_ip(
        db,
        addr,
        Registry::Apnic,
        Some(delegated),
        None,
        rdap,
        store,
        geofeed,
        limiter,
        stats,
    )
    .await
}

#[tokio::test]
async fn stored_result_carries_no_queue_provenance() {
    // GIVEN a mock advertising a geofeed with two valid RFC 8805 lines
    let csv = "1.0.0.0/25,AU,QLD,Brisbane,\n1.0.0.128/25,NZ,AUK,Auckland,\n";
    let port = spawn_mock(200, rdap_network_with_geofeed, 200, csv.to_string()).await;
    let ctx = db::testutil::fresh_db().await;
    let store = mock_bootstrap_store(port);
    let (rdap, geofeed, limiter) = mock_clients();

    // WHEN the bypass core processes the prefix with no job id
    let mut stats = DequeueStats::default();
    let outcome = bypass(&ctx.db, &store, &rdap, &geofeed, &limiter, &mut stats)
        .await
        .expect("stored");
    // THEN the item reports stored
    assert_eq!(outcome, ItemOutcome::Stored);

    // AND the result row exists with the href and CSV but a NULL job id
    let (job_id, href, csv_stored): (Option<i64>, Option<String>, bool) = sqlx::query_as(
        "SELECT job_id, geofeed_href, geofeed_csv IS NOT NULL FROM rdap_results WHERE address = $1",
    )
    .bind(IpAddr::from([1, 0, 0, 0]))
    .fetch_one(ctx.db.pool())
    .await
    .expect("read result row");
    assert_eq!(job_id, None, "a bypass run must leave no queue provenance");
    assert_eq!(
        href.as_deref(),
        Some(format!("http://127.0.0.1:{port}/geo.csv").as_str())
    );
    assert!(csv_stored, "the validated CSV must be stored");

    // AND both feed lines became entry rows
    let entries: i64 =
        sqlx::query_scalar("SELECT count(*) FROM geofeed_entries WHERE rdap_result_address = $1")
            .bind(IpAddr::from([1, 0, 0, 0]))
            .fetch_one(ctx.db.pool())
            .await
            .expect("count entries");
    assert_eq!(entries, 2);
}

#[tokio::test]
async fn no_geofeed_link_stores_result_without_entries() {
    // GIVEN a network response with no geofeed link
    let port = spawn_mock(200, rdap_network_without_geofeed, 200, String::new()).await;
    let ctx = db::testutil::fresh_db().await;
    let store = mock_bootstrap_store(port);
    let (rdap, geofeed, limiter) = mock_clients();

    // WHEN bypassed
    let mut stats = DequeueStats::default();
    let outcome = bypass(&ctx.db, &store, &rdap, &geofeed, &limiter, &mut stats)
        .await
        .expect("stored");
    assert_eq!(outcome, ItemOutcome::Stored);

    // THEN the result is stored with no href and no entries
    let (href, entries): (Option<String>, i64) = sqlx::query_as(
        "SELECT r.geofeed_href, \
         (SELECT count(*) FROM geofeed_entries e WHERE e.rdap_result_address = r.address) \
         FROM rdap_results r WHERE r.address = $1",
    )
    .bind(IpAddr::from([1, 0, 0, 0]))
    .fetch_one(ctx.db.pool())
    .await
    .expect("read row");
    assert_eq!(href, None);
    assert_eq!(entries, 0);
}

#[tokio::test]
async fn not_found_is_reported_and_nothing_is_stored() {
    // GIVEN a mock that answers the RDAP query with 404
    let body = r#"{"errorCode":404,"title":"not found"}"#.to_string();
    let port = spawn_mock(404, move |_| body.clone(), 404, String::new()).await;
    let ctx = db::testutil::fresh_db().await;
    let store = mock_bootstrap_store(port);
    let (rdap, geofeed, limiter) = mock_clients();

    // WHEN bypassed
    let mut stats = DequeueStats::default();
    let outcome = bypass(&ctx.db, &store, &rdap, &geofeed, &limiter, &mut stats)
        .await
        .expect("not an error");
    // THEN it is NotFound, and no result row exists
    assert!(matches!(outcome, ItemOutcome::NotFound { .. }));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM rdap_results")
        .fetch_one(ctx.db.pool())
        .await
        .expect("count");
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn invalid_geofeed_is_a_permanent_failure_but_the_result_is_stored() {
    // GIVEN a mock advertising a geofeed that is not RFC 8805 at all
    let html = "<html><body>not a feed</body></html>".to_string();
    let port = spawn_mock(200, rdap_network_with_geofeed, 200, html).await;
    let ctx = db::testutil::fresh_db().await;
    let store = mock_bootstrap_store(port);
    let (rdap, geofeed, limiter) = mock_clients();

    // WHEN bypassed
    let mut stats = DequeueStats::default();
    let err = bypass(&ctx.db, &store, &rdap, &geofeed, &limiter, &mut stats)
        .await
        .expect_err("an invalid feed fails the item");
    // THEN the failure is permanent (retrying cannot change it)
    assert!(err.permanent, "an invalid feed must be a permanent failure");

    // AND the RDAP result is still stored, href kept, CSV dropped
    let (href, csv_stored): (Option<String>, bool) = sqlx::query_as(
        "SELECT geofeed_href, geofeed_csv IS NOT NULL FROM rdap_results WHERE address = $1",
    )
    .bind(IpAddr::from([1, 0, 0, 0]))
    .fetch_one(ctx.db.pool())
    .await
    .expect("read row");
    assert_eq!(
        href.as_deref(),
        Some(format!("http://127.0.0.1:{port}/geo.csv").as_str())
    );
    assert!(!csv_stored, "an invalid feed's bytes must not be stored");

    // AND the rejection is recorded as geofeed error rows (the unparseable
    // line's field failure plus the file-level `no_valid_entries` verdict)
    let codes: Vec<String> = sqlx::query_scalar("SELECT code FROM geofeed_errors ORDER BY code")
        .fetch_all(ctx.db.pool())
        .await
        .expect("read error codes");
    assert!(
        codes.iter().any(|c| c == "no_valid_entries"),
        "the file-level rejection must be recorded, got {codes:?}"
    );
    assert!(
        codes.iter().any(|c| c == "field_invalid"),
        "the offending line's field failure must be recorded, got {codes:?}"
    );
}

#[tokio::test]
async fn a_second_identical_run_reports_the_feed_unchanged() {
    // GIVEN a first bypass run that stored a two-line feed
    let csv = "1.0.0.0/25,AU,QLD,Brisbane,\n1.0.0.128/25,NZ,AUK,Auckland,\n";
    let port = spawn_mock(200, rdap_network_with_geofeed, 200, csv.to_string()).await;
    let ctx = db::testutil::fresh_db().await;
    let store = mock_bootstrap_store(port);
    let (rdap, geofeed, limiter) = mock_clients();
    let mut stats = DequeueStats::default();
    bypass(&ctx.db, &store, &rdap, &geofeed, &limiter, &mut stats)
        .await
        .expect("first run stored");
    assert_eq!(stats.geofeed_rows, 2, "the first run writes both lines");

    // WHEN the same prefix is processed again against the same feed
    let before_unchanged = stats.geofeed_unchanged;
    bypass(&ctx.db, &store, &rdap, &geofeed, &limiter, &mut stats)
        .await
        .expect("second run stored");
    // THEN the entry set hashes identically and the rewrite is skipped —
    // the delta the binary's `unchanged` report keys on
    assert_eq!(stats.geofeed_unchanged, before_unchanged + 1);
    assert_eq!(
        stats.geofeed_rows, 2,
        "a skipped rewrite adds no rows beyond the first run's"
    );
}
