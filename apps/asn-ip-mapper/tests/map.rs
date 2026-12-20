//! Integration tests for the ASN-IP Mapper's HTMX map endpoint against a real
//! Postgres (via `db::testutil`), covering IP/CIDR/ASN entry points, the
//! no-reg-id and no-delegation errors, and the not-configured page.
//! Run with `cargo test -p asn-ip-mapper` (the dev-dependency enables
//! `db/testutil`; the workspace gate `just test` covers it too).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use db::nro::{self, NewAsnAllocation, NewIpNetwork};
use db::results::Registry;
use db::testutil::fresh_db;
use http_body_util::BodyExt;
use tower::ServiceExt;

/// Seed two orgs plus one reg-id-less network.
///
/// - `arin / ORANGE-TEST` (us): two networks, one ASN range
/// - `ripencc / EXAMPLE-TEST` (de): one network, one single-ASN allocation
/// - `arin / <none>`: 10.0.0.0/8 with no reg-id (unresolvable org)
async fn seed(db: &db::Db) {
    let nets = vec![
        ip_net(
            Registry::Arin,
            Some("ORANGE-TEST"),
            "192.0.2.0/24",
            Some("us"),
        ),
        ip_net(
            Registry::Arin,
            Some("ORANGE-TEST"),
            "198.51.100.0/24",
            Some("us"),
        ),
        ip_net(
            Registry::Ripencc,
            Some("EXAMPLE-TEST"),
            "203.0.113.0/24",
            Some("de"),
        ),
        ip_net(Registry::Arin, None, "10.0.0.0/8", None),
    ];
    let asns = vec![
        asn_alloc(
            Registry::Arin,
            Some("ORANGE-TEST"),
            64496,
            64500,
            Some("us"),
        ),
        asn_alloc(
            Registry::Ripencc,
            Some("EXAMPLE-TEST"),
            65000,
            65000,
            Some("de"),
        ),
    ];
    let mut tx = db.pool().begin().await.expect("begin tx");
    nro::upsert_ip_networks_tx(&mut tx, &nets)
        .await
        .expect("seed networks");
    nro::upsert_asn_allocations_tx(&mut tx, &asns)
        .await
        .expect("seed asns");
    tx.commit().await.expect("commit");
}

fn ip_net(
    registry: Registry,
    reg_id: Option<&str>,
    network: &str,
    cc: Option<&str>,
) -> NewIpNetwork {
    NewIpNetwork {
        registry,
        reg_id: reg_id.map(str::to_string),
        network: network.parse().unwrap(),
        cc: cc.map(str::to_string),
        status: "assigned".to_string(),
        record_date: None,
        record_count: None,
        snapshot_serial: Some("20260101".to_string()),
    }
}

fn asn_alloc(
    registry: Registry,
    reg_id: Option<&str>,
    start: i64,
    end: i64,
    cc: Option<&str>,
) -> NewAsnAllocation {
    NewAsnAllocation {
        registry,
        reg_id: reg_id.map(str::to_string),
        asn_start: start,
        asn_end: end,
        cc: cc.map(str::to_string),
        status: "assigned".to_string(),
        record_date: None,
        snapshot_serial: Some("20260101".to_string()),
    }
}

/// Issue a GET /api/map?query=<query> against a fresh router on `db`.
async fn map(db: db::Db, query: &str) -> (StatusCode, String) {
    let app = asn_ip_mapper::router("/", Some(db), "/rdap-explorer", "/my-ip", "/geofeeds");
    let qs = form_urlencoded::Serializer::new(String::new())
        .append_pair("query", query)
        .finish();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/map?{qs}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn map_from_ip_returns_full_org_holdings() {
    // GIVEN a seeded delegation set
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN querying an address inside one of ORANGE-TEST's networks
    let (status, body) = map(ctx.db.clone(), "192.0.2.1").await;

    // THEN the org header and its FULL holdings appear (both networks, the
    // ASN range), not just the containing block
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    assert!(body.contains("arin &middot; ORANGE-TEST") || body.contains("arin · ORANGE-TEST"));
    assert!(body.contains("192.0.2.0/24"));
    assert!(body.contains("198.51.100.0/24"));
    assert!(!body.contains("203.0.113.0/24"));
    assert!(body.contains("AS64496 – AS64500"));
    // AND the summary attribute carries the registry + counts (no reg-id)
    // for the history panel
    assert!(body.contains("data-summary=\"arin: 2 IP networks, 1 ASN\""));
}

#[tokio::test]
async fn map_from_cidr_resolves_the_enclosing_org() {
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // GIVEN a query CIDR equal to a stored network
    // WHEN mapped
    let (status, body) = map(ctx.db.clone(), "192.0.2.0/24").await;
    // THEN the same org's full set comes back
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("ORANGE-TEST"));
    assert!(body.contains("198.51.100.0/24"));
}

#[tokio::test]
async fn map_from_asn_returns_the_owning_networks() {
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // GIVEN an ASN inside a range allocation
    // WHEN mapped
    let (status, body) = map(ctx.db.clone(), "64497").await;
    // THEN the owning org's networks AND its full ASN set appear
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("ORANGE-TEST"));
    assert!(body.contains("192.0.2.0/24"));
    assert!(body.contains("AS64496 – AS64500"));
    assert_eq!(
        body.matches("203.0.113.0/24").count(),
        0,
        "the other org's networks must not leak in"
    );
}

#[tokio::test]
async fn map_from_asn_with_as_prefix_and_from_other_org() {
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // GIVEN an "AS"-prefixed query for the second org's single-ASN allocation
    let (status, body) = map(ctx.db.clone(), "AS65000").await;
    // THEN it resolves to EXAMPLE-TEST with its network
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("EXAMPLE-TEST"));
    assert!(body.contains("203.0.113.0/24"));
    assert!(body.contains("AS65000"));
}

#[tokio::test]
async fn map_rdap_links_use_the_right_query_types() {
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    let (_status, body) = map(ctx.db.clone(), "192.0.2.1").await;

    // Network links query the CIDR type; ASN links query as_number on the
    // range start. (Askama escapes the `&` to `&#38;` in the href, which the
    // browser reads back as `&`.)
    assert!(body.contains("query=192.0.2.0%2F24&#38;type=ip_v4_cidr"));
    assert!(body.contains("query=64496&#38;type=as_number"));

    // AND every network row carries a GEO link into the Geofeeds app,
    // while ASN rows carry none (an ASN is not a geofeed resource).
    assert!(body.contains("href=\"/geofeeds?query=192.0.2.0%2F24\""));
    assert!(body.contains(">GEO</span>"));
    assert!(!body.contains("/geofeeds?query=64496"));
}

#[tokio::test]
async fn map_reports_user_level_failures_as_error_fragments() {
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // GIVEN an address covered only by a reg-id-less delegation
    // WHEN mapped
    let (status, body) = map(ctx.db.clone(), "10.0.0.1").await;
    // THEN it reports the unresolvable org rather than an empty success
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"error\""));
    assert!(body.contains("no reg-id"));

    // AND an address outside the delegation set
    let (status, body) = map(ctx.db.clone(), "1.1.1.1").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("No NRO delegation"));

    // AND garbage input
    let (status, body) = map(ctx.db.clone(), "not a resource").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("not an IP address"));

    // AND empty input
    let (status, body) = map(ctx.db.clone(), "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Enter an IP address"));
}

#[tokio::test]
async fn map_without_a_database_reports_not_configured() {
    // GIVEN a router with no database handle
    let app = asn_ip_mapper::router("/", None, "/rdap-explorer", "/my-ip", "/geofeeds");

    // WHEN the page is requested
    let resp = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    // THEN it renders the not-configured page, not a 404
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("Not configured"));

    // AND the map endpoint answers with a swap-able error fragment
    let app = asn_ip_mapper::router("/", None, "/rdap-explorer", "/my-ip", "/geofeeds");
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/map?query=8.8.8.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("not configured"),
        "map without a db must swap in a not-configured error fragment"
    );
}

#[tokio::test]
async fn map_always_returns_a_fragment_even_for_weird_query_strings() {
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = asn_ip_mapper::router("/", Some(ctx.db), "/rdap-explorer", "/my-ip", "/geofeeds");

    // GIVEN a malformed percent-encoding in the query string
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/map?query=%zz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // THEN it is a 200 error fragment rather than a bare 400
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("data-status=\"error\""));
}

/// Render the explorer page and return its body.
async fn home(app: axum::Router, uri: &str) -> String {
    let resp = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string()
}

#[tokio::test]
async fn home_page_wires_up_the_my_ip_help_link() {
    // GIVEN a router using the default my-ip base
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN the explorer page is rendered
    let body = home(
        asn_ip_mapper::router(
            "/",
            Some(ctx.db.clone()),
            "/rdap-explorer",
            "/my-ip",
            "/geofeeds",
        ),
        "/",
    )
    .await;

    // THEN it carries the resolved endpoint and the help line that stays
    // hidden until the address resolves
    assert!(body.contains("const MY_IP_API = '/my-ip/api/ip';"));
    assert!(body.contains("x-show=\"myIp\""));
    assert!(body.contains("runExample(myIp)"));
    // AND init() actually kicks off the fetch — without this call the feature
    // is dead but every other assertion still passes.
    assert!(body.contains("this.fetchMyIp()"));

    // AND a non-default my-ip base threads through instead of the default
    let body = home(
        asn_ip_mapper::router(
            "/mapper",
            Some(ctx.db),
            "/rdap-explorer",
            "/addr",
            "/geofeeds",
        ),
        "/mapper",
    )
    .await;
    assert!(body.contains("const MY_IP_API = '/addr/api/ip';"));
}

#[tokio::test]
async fn my_ip_api_at_the_root_base_has_no_doubled_slash() {
    // GIVEN a my-ip base of exactly "/"
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN the explorer page is rendered
    let body = home(
        asn_ip_mapper::router("/", Some(ctx.db), "/rdap-explorer", "/", "/geofeeds"),
        "/",
    )
    .await;

    // THEN the composed URL is "/api/ip", not "//api/ip"
    assert!(body.contains("const MY_IP_API = '/api/ip';"));
    assert!(!body.contains("//api/ip"));
}
