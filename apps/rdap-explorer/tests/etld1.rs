//! Integration tests for the rdap-explorer eTLD+1 suggestion endpoint
//! (`GET /api/etld1`) against a real Postgres (via `db::testutil`).
//!
//! The endpoint backs the "query the registrable domain instead" hint shown
//! when a domain query 404s. It resolves the name against the RDAP-covered
//! public suffixes and only suggests when a registrable domain exists and
//! differs from the queried name. The router is built with
//! `router_with_cache` so these tests carry no IANA network dependency.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use db::psl::{self, NewPslEntry};
use db::testutil::fresh_db;
use http_body_util::BodyExt;
use rdap_explorer::iana::IanaCache;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower::ServiceExt;

/// An empty IANA cache — the suggestion endpoint never reads it.
fn empty_cache() -> IanaCache {
    Arc::new(RwLock::new(Vec::new()))
}

/// Build a PSL entry with an explicit RDAP-coverage flag.
fn entry(line: &str, has_rdap: bool) -> NewPslEntry {
    let mut e = NewPslEntry::from_entry(line).expect("valid PSL line");
    e.has_rdap = has_rdap;
    e
}

/// Seed RDAP-covered suffixes (`com`, `uk`, `co.uk`, `рф`, the `*.ck`
/// wildcard and its `!www.ck` exception) plus one present-but-not-covered
/// TLD (`invalid`).
async fn seed(db: &db::Db) {
    let entries = vec![
        entry("com", true),
        entry("uk", true),
        entry("co.uk", true),
        entry("рф", true),
        entry("*.ck", true),
        entry("!www.ck", true),
        entry("invalid", false),
    ];
    let n = psl::replace_all(db, &entries, "TEST_VERSION", "TEST_COMMIT")
        .await
        .expect("replace_all");
    assert_eq!(n, 7);
}

/// Issue `GET /api/etld1?name=<query>` and return the status + parsed JSON.
async fn etld1(app: Router, query: &str) -> (StatusCode, Value) {
    let qs = form_urlencoded::Serializer::new(String::new())
        .append_pair("name", query)
        .finish();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/etld1?{qs}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).expect("valid JSON payload");
    (status, json)
}

#[tokio::test]
async fn subdomain_under_rdap_suffix_suggests_registrable_domain() {
    // GIVEN a seeded PSL where `com` is RDAP-covered
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN a subdomain that 404'd is looked up
    let (status, json) = etld1(app, "www.foobar.com").await;

    // THEN it suggests the registrable domain (eTLD+1)
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["query"], "www.foobar.com");
    assert_eq!(json["etld"], "com");
    assert_eq!(json["registrable"], "foobar.com");
    assert_eq!(json["suggest"], "foobar.com");
}

#[tokio::test]
async fn registrable_domain_itself_suggests_nothing() {
    // GIVEN the same seeded PSL
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN the query is already the registrable domain
    let (status, json) = etld1(app, "foobar.com").await;

    // THEN there is nothing to suggest (re-querying would be a no-op)
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["registrable"], "foobar.com");
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn public_suffix_itself_suggests_nothing() {
    // GIVEN the same seeded PSL
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN the query is the eTLD itself (no registrable label beneath it)
    let (status, json) = etld1(app, "com").await;

    // THEN there is no registrable domain and nothing to suggest
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["etld"], "com");
    assert!(json["registrable"].is_null());
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn non_rdap_suffix_suggests_nothing() {
    // GIVEN a TLD that is present but flagged as not RDAP-covered
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN a name under that non-covered TLD is looked up
    let (status, json) = etld1(app, "foo.bar.invalid").await;

    // THEN the RDAP-only resolve finds nothing and there is no suggestion
    assert_eq!(status, StatusCode::OK);
    assert!(json["etld"].is_null());
    assert!(json["registrable"].is_null());
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn multi_label_suffix_suggests_registrable_domain() {
    // GIVEN a multi-label RDAP-covered suffix `co.uk`
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN a deep subdomain is looked up
    let (status, json) = etld1(app, "a.b.example.co.uk").await;

    // THEN the eTLD is `co.uk` and the registrable domain is suggested
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["etld"], "co.uk");
    assert_eq!(json["registrable"], "example.co.uk");
    assert_eq!(json["suggest"], "example.co.uk");
}

#[tokio::test]
async fn unicode_query_is_normalised_to_a_labels() {
    // GIVEN an RDAP-covered IDN TLD (`рф` -> `xn--p1ai`)
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN a Unicode subdomain is looked up
    let (status, json) = etld1(app, "www.домен.рф").await;

    // THEN the response is fully normalised to A-labels
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["etld"], "xn--p1ai");
    let query = json["query"].as_str().unwrap();
    let registrable = json["registrable"].as_str().unwrap();
    assert!(query.is_ascii(), "query should be punycode: {query}");
    assert!(registrable.ends_with(".xn--p1ai"), "got {registrable}");
    assert_eq!(json["suggest"], registrable);
}

#[tokio::test]
async fn wildcard_and_exception_resolve_through_endpoint() {
    // GIVEN a seeded `*.ck` wildcard and its `!www.ck` exception
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN a name sits above the exception
    let (status, json) = etld1(app.clone(), "a.www.ck").await;
    // THEN the exception wins: eTLD `ck`, registrable `www.ck` is suggested
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["etld"], "ck");
    assert_eq!(json["registrable"], "www.ck");
    assert_eq!(json["suggest"], "www.ck");

    // AND a non-exception label under the wildcard resolves normally
    // (`c.b.foo.ck` sits above the registrable `b.foo.ck`)
    let (status, json) = etld1(app, "c.b.foo.ck").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["etld"], "foo.ck");
    assert_eq!(json["registrable"], "b.foo.ck");
    assert_eq!(json["suggest"], "b.foo.ck");
}

#[tokio::test]
async fn whitespace_name_is_answered_with_no_suggestion() {
    // GIVEN a seeded PSL
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN a non-empty param normalises to nothing
    let (status, json) = etld1(app, "   ").await;

    // THEN it is a 200 with no suggestion (no DB round-trip)
    assert_eq!(status, StatusCode::OK);
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn overlong_name_skips_resolution() {
    // GIVEN a seeded PSL
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN a name over the 253-char cap is looked up (128 single-char labels)
    let long = vec!["a"; 128].join(".");
    assert_eq!(long.len(), 255);
    let (status, json) = etld1(app, &long).await;

    // THEN it is a 200 with no suggestion (the cap short-circuits the lookup)
    assert_eq!(status, StatusCode::OK);
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn missing_name_param_is_answered_with_no_suggestion() {
    // GIVEN a seeded PSL
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN the request carries no `name` parameter at all
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/etld1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN the `#[serde(default)]` path yields an empty name and no suggestion
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).expect("valid JSON payload");
    assert_eq!(json["query"], "");
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn malformed_query_string_is_answered_with_200() {
    // GIVEN a seeded PSL
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN the query string makes the extractor reject (`name[a]=b` tries to
    // bind a map into the `name: String` field)
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/etld1?name%5Ba%5D=b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN the `Result<Query<_>, QueryRejection>` extractor swallows the
    // rejection and the endpoint still answers 200 with no suggestion
    // (a bare `Query<_>` signature would regress this to a 400)
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).expect("valid JSON payload");
    assert_eq!(json["query"], "");
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn no_database_suggests_nothing() {
    // GIVEN a router with no database handle
    let app = rdap_explorer::router_with_cache("/", None, empty_cache(), "/my-ip");

    // WHEN any name is looked up
    let (status, json) = etld1(app, "www.foobar.com").await;

    // THEN it answers 200 with no suggestion (the explorer stays usable)
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["query"], "www.foobar.com");
    assert!(json["etld"].is_null());
    assert!(json["registrable"].is_null());
    assert!(json["suggest"].is_null());
}

#[tokio::test]
async fn empty_name_is_answered_with_no_suggestion() {
    // GIVEN a seeded PSL
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = rdap_explorer::router_with_cache("/", Some(ctx.db), empty_cache(), "/my-ip");

    // WHEN the name is empty (un-normalisable)
    let (status, json) = etld1(app, "").await;

    // THEN it is a 200 with no suggestion rather than an error
    assert_eq!(status, StatusCode::OK);
    assert!(json["suggest"].is_null());
}

/// Render the explorer page and return its body.
async fn home(app: Router, uri: &str) -> String {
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
    // WHEN the explorer page is rendered
    let body = home(
        rdap_explorer::router_with_cache("/", None, empty_cache(), "/my-ip"),
        "/",
    )
    .await;

    // THEN the meta tag carries the resolved endpoint the client reads
    assert!(body.contains("name=\"my-ip-api\" content=\"/my-ip/api/ip\""));
    assert!(body.contains("myIpApi:"));

    // AND the How-to-use line stays hidden until the address resolves
    assert!(body.contains("x-show=\"myIp\""));
    assert!(body.contains("runExample(myIp)"));
    // AND init() actually kicks off the fetch — without this call the feature
    // is dead but every other assertion still passes.
    assert!(body.contains("this.fetchMyIp()"));

    // AND a non-default my-ip base threads through instead of the default
    let body = home(
        rdap_explorer::router_with_cache("/rdap", None, empty_cache(), "/addr"),
        "/rdap",
    )
    .await;
    assert!(body.contains("name=\"my-ip-api\" content=\"/addr/api/ip\""));
}

#[tokio::test]
async fn my_ip_api_at_the_root_base_has_no_doubled_slash() {
    // GIVEN a my-ip base of exactly "/"
    // WHEN the explorer page is rendered
    let body = home(
        rdap_explorer::router_with_cache("/", None, empty_cache(), "/"),
        "/",
    )
    .await;

    // THEN the composed URL is "/api/ip", not "//api/ip"
    assert!(body.contains("name=\"my-ip-api\" content=\"/api/ip\""));
    assert!(!body.contains("//api/ip"));
}
