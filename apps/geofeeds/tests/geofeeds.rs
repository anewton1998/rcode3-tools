//! Integration tests for the Geofeeds app's HTMX endpoint against a real
//! Postgres (via `db::testutil`), covering the contained-entries path, the
//! repaired/created_at/rdap_result_address display fields, the no-entries
//! fallback to the error stores, and the not-configured page.
//! Run with `cargo test -p geofeeds` (the dev-dependency enables
//! `db/testutil`; the workspace gate `just test` covers it too).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use db::geofeed::{self, GeofeedClaim, NewGeofeedEntry};
use db::geofeed_errors::{self, GeofeedErrorKind, GeofeedErrorSeverity, NewGeofeedError};
use db::rdap_errors::{self, NewRdapError, RdapErrorKind, RdapErrorSeverity};
use db::results::{self, Registry};
use db::testutil::fresh_db;
use http_body_util::BodyExt;
use std::net::IpAddr;
use tower::ServiceExt;

/// Seed an RDAP result row (the FK parent for geofeed entries).
async fn seed_result(db: &db::Db, addr: &str, href: Option<&str>) {
    let address: IpAddr = addr.parse().unwrap();
    results::upsert_rdap_result(
        db,
        address,
        Registry::Arin,
        None,
        None,
        "{}",
        href,
        None,
        None,
        None,
    )
    .await
    .expect("seed rdap result");
}

/// Seed geofeed entries hanging off `addr`.
async fn seed_entries(db: &db::Db, addr: &str, entries: &[NewGeofeedEntry]) {
    let address: IpAddr = addr.parse().unwrap();
    let mut tx = db.pool().begin().await.expect("begin tx");
    geofeed::replace_entries(&mut tx, address, entries)
        .await
        .expect("seed entries");
    tx.commit().await.expect("commit");
}

fn entry(prefix: &str, claim: GeofeedClaim, repaired: bool) -> NewGeofeedEntry {
    NewGeofeedEntry {
        prefix: prefix.parse().unwrap(),
        claim,
        sig_claim: GeofeedClaim::NotApplicable,
        alpha2code: Some("US".to_string()),
        region: Some("US-CA".to_string()),
        city: Some("Mountain View".to_string()),
        postal_code: Some("94043".to_string()),
        line_number: 7,
        repaired,
    }
}

/// An entry with explicit geo fields — any of them absent.
fn entry_fields(
    prefix: &str,
    alpha2code: Option<&str>,
    region: Option<&str>,
    city: Option<&str>,
    postal_code: Option<&str>,
) -> NewGeofeedEntry {
    NewGeofeedEntry {
        prefix: prefix.parse().unwrap(),
        claim: GeofeedClaim::Contained,
        sig_claim: GeofeedClaim::NotApplicable,
        alpha2code: alpha2code.map(str::to_string),
        region: region.map(str::to_string),
        city: city.map(str::to_string),
        postal_code: postal_code.map(str::to_string),
        line_number: 3,
        repaired: false,
    }
}

/// Every `data-copy` value in a fragment, in document order.
fn copied_values(body: &str) -> Vec<String> {
    const KEY: &str = "data-copy=\"";
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find(KEY) {
        let tail = &rest[start + KEY.len()..];
        let Some(end) = tail.find('"') else {
            break;
        };
        out.push(tail[..end].to_string());
        rest = &tail[end..];
    }
    out
}

/// Issue a GET /api/geofeeds?query=<query> against a fresh router on `db`.
async fn lookup(db: db::Db, query: &str) -> (StatusCode, String) {
    let app = geofeeds::router("/", Some(db), "/rdap-explorer", "/my-ip", None);
    let qs = form_urlencoded::Serializer::new(String::new())
        .append_pair("query", query)
        .finish();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/geofeeds?{qs}"))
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
async fn contained_entries_render_with_iso_names_and_provenance() {
    // GIVEN a result with one clean and one repaired contained entry
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "192.0.2.1", Some("https://example.com/feed.csv")).await;
    seed_entries(
        &ctx.db,
        "192.0.2.1",
        &[
            entry("192.0.2.0/24", GeofeedClaim::Contained, false),
            entry("192.0.2.0/25", GeofeedClaim::Contained, true),
        ],
    )
    .await;

    // WHEN querying the result address (both prefixes contain it)
    let (status, body) = lookup(ctx.db.clone(), "192.0.2.1").await;

    // THEN both entries render with server-side ISO 3166 enrichment
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    // AND each copy button sits next to the thing it copies: the name's
    // trails the name, the code's is inside the parentheses with the code
    assert!(body.contains("United States of America<button"));
    assert!(body.contains("(US<button"));
    assert!(body.contains("California<button"));
    assert!(body.contains("(US-CA<button"));
    assert!(body.contains("Mountain View"));
    assert!(body.contains("192.0.2.0/24"));
    assert!(body.contains("192.0.2.0/25"));
    // AND the repaired entry is flagged, with the note explaining that the
    // displayed geo values are the repaired ones, while the clean entry is
    // explicitly "no"
    assert!(body.contains(">yes<"));
    assert!(body.contains("accepted after a recoverable repair"));
    assert!(body.contains(">no<"));
    // AND the created timestamp and rdap_result_address are shown
    assert!(body.contains("UTC"));
    assert!(body.contains("192.0.2.1"));
    // AND the advertised geofeed href renders with a download arrow
    assert!(body.contains("https://example.com/feed.csv"));
    assert!(body.contains("geofeed_download"));
    // AND the summary attribute counts the entries
    assert!(body.contains("data-summary=\"2 contained geofeed entries\""));
}

#[tokio::test]
async fn every_geo_field_offers_its_own_copy_button() {
    // GIVEN one contained entry with every geo field present
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "192.0.2.1", None).await;
    seed_entries(
        &ctx.db,
        "192.0.2.1",
        &[entry_fields(
            "192.0.2.0/24",
            Some("US"),
            Some("US-CA"),
            Some("Mountain View"),
            Some("94043"),
        )],
    )
    .await;

    // WHEN queried
    let (status, body) = lookup(ctx.db.clone(), "192.0.2.1").await;

    // THEN name and code are each separately copyable, city and postal once
    // each, in display order
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        copied_values(&body),
        vec![
            "United States of America",
            "US",
            "California",
            "US-CA",
            "Mountain View",
            "94043",
        ]
    );
    // AND each button says what it copies
    assert!(body.contains("title=\"Copy country name to clipboard\""));
    assert!(body.contains("title=\"Copy country code to clipboard\""));
    assert!(body.contains("title=\"Copy region name to clipboard\""));
    assert!(body.contains("title=\"Copy region code to clipboard\""));
    assert!(body.contains("title=\"Copy city to clipboard\""));
    assert!(body.contains("title=\"Copy postal code to clipboard\""));
}

#[tokio::test]
async fn absent_geo_fields_render_no_copy_button() {
    // GIVEN an entry that carries only a country
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "198.51.100.1", None).await;
    seed_entries(
        &ctx.db,
        "198.51.100.1",
        &[entry_fields(
            "198.51.100.0/24",
            Some("DE"),
            None,
            None,
            None,
        )],
    )
    .await;

    // WHEN queried
    let (status, body) = lookup(ctx.db.clone(), "198.51.100.1").await;

    // THEN only the country's name and code are copyable
    assert_eq!(status, StatusCode::OK);
    let vals = copied_values(&body);
    assert_eq!(vals.len(), 2, "only the country copies: {vals:?}");
    assert_eq!(vals[1], "DE");
    // AND the absent fields show a bare em dash, nothing to copy
    assert!(body.contains("<td class=\"data_key\">Region</td><td class=\"wrap_value\">—</td>"));
    assert!(body.contains("<td class=\"data_key\">City</td><td class=\"wrap_value\">—</td>"));
    assert!(
        body.contains("<td class=\"data_key\">Postal code</td><td class=\"wrap_value\">—</td>")
    );
}

#[tokio::test]
async fn a_feed_value_with_an_apostrophe_cannot_break_the_handler() {
    // GIVEN a city name carrying an apostrophe — ordinary feed data
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "203.0.113.9", None).await;
    seed_entries(
        &ctx.db,
        "203.0.113.9",
        &[entry_fields(
            "203.0.113.8/29",
            Some("US"),
            None,
            Some("St. John's"),
            None,
        )],
    )
    .await;

    // WHEN queried
    let (_, body) = lookup(ctx.db.clone(), "203.0.113.9").await;

    // THEN the value arrives HTML-escaped in the attribute ...
    assert!(
        copied_values(&body).contains(&"St. John&#39;s".to_string()),
        "got: {:?}",
        copied_values(&body)
    );
    // ... and the handler never embeds a value in its JS literal: it reads
    // the attribute back, so no feed string can escape the string context
    let handler = body
        .split("x-on:click=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default();
    assert_eq!(
        handler,
        "copyToClipboard($el.dataset.copy).then(() => { copied = true; setTimeout(() => copied = false, 2000) }).catch((e) => { console.warn('copy failed', e); $el.classList.add('copy_failed'); setTimeout(() => $el.classList.remove('copy_failed'), 2000) })"
    );
}

#[tokio::test]
async fn a_feed_value_with_a_double_quote_stays_inside_its_attribute() {
    // GIVEN a city whose name contains a double quote
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "203.0.113.20", None).await;
    seed_entries(
        &ctx.db,
        "203.0.113.20",
        &[entry_fields(
            "203.0.113.16/28",
            Some("US"),
            None,
            Some("Tall \"Dog\" Wood"),
            None,
        )],
    )
    .await;

    // WHEN queried
    let (_, body) = lookup(ctx.db.clone(), "203.0.113.20").await;

    // THEN the quotes arrive escaped, so the attribute was never closed
    // early — an unescaped value would have truncated at `Tall `
    assert_eq!(
        copied_values(&body),
        vec!["United States of America", "US", "Tall &#34;Dog&#34; Wood"]
    );
    // AND every button carries exactly one data-copy, each with an aria-label
    assert_eq!(
        body.matches("class=\"copy_btn\"").count(),
        copied_values(&body).len()
    );
    assert!(body.contains("aria-label=\"Copy city to clipboard\""));
    assert!(body.contains("aria-label=\"Copy country name to clipboard\""));
}

#[tokio::test]
async fn query_excludes_sibling_prefixes_that_do_not_contain_it() {
    // GIVEN a feed of sibling /24s advertised under one RDAP result — the
    // shape that previously leaked every line of the feed regardless of the
    // queried address
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "45.4.104.0", None).await;
    seed_entries(
        &ctx.db,
        "45.4.104.0",
        &[
            entry("45.4.104.0/24", GeofeedClaim::Contained, false),
            entry("45.4.105.0/24", GeofeedClaim::Contained, false),
            entry("45.4.106.0/24", GeofeedClaim::Contained, false),
            entry("45.4.107.0/24", GeofeedClaim::Contained, false),
        ],
    )
    .await;

    // WHEN querying 45.4.104.0
    let (status, body) = lookup(ctx.db.clone(), "45.4.104.0").await;

    // THEN only the prefix that actually contains the queried address renders
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    assert!(body.contains("45.4.104.0/24"));
    assert!(!body.contains("45.4.105.0/24"));
    assert!(!body.contains("45.4.106.0/24"));
    assert!(!body.contains("45.4.107.0/24"));
    assert!(body.contains("data-summary=\"1 contained geofeed entry\""));
}

#[tokio::test]
async fn entries_render_as_key_value_rows() {
    // GIVEN a single contained entry
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "192.0.2.1", None).await;
    seed_entries(
        &ctx.db,
        "192.0.2.1",
        &[entry("192.0.2.0/24", GeofeedClaim::Contained, false)],
    )
    .await;

    // WHEN queried
    let (_, body) = lookup(ctx.db.clone(), "192.0.2.1").await;

    // THEN every field is its own labelled key/value line, in the same
    // data_key shape the other explorers use
    for key in [
        "Queried",
        "Query type",
        "Entries",
        "Country",
        "Region",
        "City",
        "Postal code",
        "Source line",
        "Repaired",
        "Created",
        "RDAP result",
    ] {
        assert!(
            body.contains(&format!("<td class=\"data_key\">{key}</td>")),
            "missing key/value row for {key}"
        );
    }

    // AND with no advertised geofeed href, the Geofeed row is absent
    assert!(!body.contains(">Geofeed<"));
}

#[tokio::test]
async fn non_contained_claims_are_excluded() {
    // GIVEN entries whose claim is not `contained`
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "192.0.2.1", None).await;
    seed_entries(
        &ctx.db,
        "192.0.2.1",
        &[
            entry("192.0.3.0/24", GeofeedClaim::Overclaimed, false),
            entry("192.0.2.0/23", GeofeedClaim::PartiallyOverclaimed, false),
        ],
    )
    .await;

    // WHEN querying the result address
    let (status, body) = lookup(ctx.db.clone(), "192.0.2.1").await;

    // THEN no entries render — but the rdap_results parent row exists, so
    // the fallback fragment shows the RDAP result context instead
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    assert!(body.contains("RDAP Result Context (1)"));
    assert!(body.contains("no entries — 1 RDAP result"));
    // AND the non-contained prefixes never appear
    assert!(!body.contains("192.0.3.0/24"));
    assert!(!body.contains("192.0.2.0/23"));
}

#[tokio::test]
async fn cidr_query_finds_containing_entries_across_results() {
    // GIVEN contained entries whose prefixes cover a /24, under two different
    // result addresses
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "192.0.2.1", None).await;
    seed_result(&ctx.db, "192.0.2.200", None).await;
    seed_entries(
        &ctx.db,
        "192.0.2.1",
        &[entry("192.0.2.0/23", GeofeedClaim::Contained, false)],
    )
    .await;
    seed_entries(
        &ctx.db,
        "192.0.2.200",
        &[entry("192.0.0.0/16", GeofeedClaim::Contained, false)],
    )
    .await;
    // AND one whose prefix does not cover the queried block
    seed_result(&ctx.db, "198.51.100.1", None).await;
    seed_entries(
        &ctx.db,
        "198.51.100.1",
        &[entry("198.51.100.0/24", GeofeedClaim::Contained, false)],
    )
    .await;

    // WHEN querying the /24
    let (status, body) = lookup(ctx.db.clone(), "192.0.2.0/24").await;

    // THEN both covering entries render, the non-covering one does not
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    assert!(body.contains("192.0.2.0/23"));
    assert!(body.contains("192.0.0.0/16"));
    assert!(!body.contains("198.51.100.0/24"));
    assert!(body.contains("data-summary=\"2 contained geofeed entries\""));
}

#[tokio::test]
async fn no_entries_falls_back_to_error_stores() {
    // GIVEN no entries, but geofeed and RDAP errors recorded under a
    // query network that covers the queried address
    let ctx = fresh_db().await;
    let addr: IpAddr = "203.0.113.7".parse().unwrap();
    let range = (
        "203.0.113.0".parse::<IpAddr>().unwrap(),
        "203.0.113.255".parse::<IpAddr>().unwrap(),
    );
    geofeed_errors::replace_errors(
        &ctx.db,
        addr,
        Registry::Arin,
        None,
        Some(range),
        &[NewGeofeedError {
            href: "https://example.com/broken.csv".to_string(),
            kind: GeofeedErrorKind::Fetch,
            severity: GeofeedErrorSeverity::Error,
            code: "http_status".to_string(),
            line_number: None,
            field: None,
            value: None,
            detail: "HTTP 404 from feed server".to_string(),
        }],
    )
    .await
    .expect("seed geofeed error");
    rdap_errors::replace_errors(
        &ctx.db,
        addr,
        Registry::Arin,
        None,
        Some(range),
        &[NewRdapError {
            kind: RdapErrorKind::Status,
            severity: RdapErrorSeverity::Error,
            code: "not_found".to_string(),
            detail: "404 for delegated block".to_string(),
        }],
    )
    .await
    .expect("seed rdap error");

    // WHEN querying an address inside the recorded range
    let (status, body) = lookup(ctx.db.clone(), "203.0.113.7").await;

    // THEN the fallback fragment shows both error categories
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    assert!(body.contains("No contained geofeed entries"));
    assert!(body.contains("Geofeed Errors (1)"));
    assert!(body.contains("https://example.com/broken.csv"));
    assert!(body.contains("http_status"));
    assert!(body.contains("RDAP Query Errors (1)"));
    assert!(body.contains("not_found"));
    assert!(body.contains("no entries — 1 geofeed error, 1 RDAP error"));
    // AND the summary is flagged warn (geofeed/RDAP errors present)
    assert!(body.contains("data-warn=\"true\""));
    // AND the recorded-problems fragment carries no RDAP handoff: the
    // problems are already explained, per-address links included
    assert!(
        !body.contains("Query RDAP to find the geofeed"),
        "the errors fragment must not offer the nothing-found handoff"
    );
}

#[tokio::test]
async fn rdap_result_context_shows_missing_feed_advertisement() {
    // GIVEN a successful RDAP result that advertised no geofeed, and no
    // entries or errors
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "198.51.100.9", None).await;

    // WHEN querying that address
    let (status, body) = lookup(ctx.db.clone(), "198.51.100.9").await;

    // THEN the fallback fragment shows the RDAP result context
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    assert!(body.contains("RDAP Result Context (1)"));
    assert!(body.contains("none advertised"));
    assert!(body.contains("no entries — 1 RDAP result"));
    // AND with no geofeed/RDAP errors, the summary is not flagged warn
    assert!(body.contains("data-warn=\"false\""));
}

#[tokio::test]
async fn ipv6_queries_resolve_contained_entries() {
    // GIVEN a v6 host-route result with a contained entry under it
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "2001:db8::1", None).await;
    seed_entries(
        &ctx.db,
        "2001:db8::1",
        &[entry("2001:db8::/64", GeofeedClaim::Contained, false)],
    )
    .await;

    // WHEN querying a v6 CIDR the entry prefix covers (equal here)
    let (status, body) = lookup(ctx.db.clone(), "2001:db8::/64").await;
    // THEN the entry resolves with its ISO names
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("IPv6 CIDR"));
    assert!(body.contains("2001:db8::/64"));
    assert!(body.contains("United States of America<button"));
    assert!(body.contains("(US<button"));
    assert!(body.contains("California<button"));

    // AND WHEN querying the exact v6 host address (/128 degenerate range)
    let (status, body) = lookup(ctx.db.clone(), "2001:db8::1").await;
    // THEN the same entry resolves
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("IPv6 address"));
    assert!(body.contains("2001:db8::/64"));
}

#[tokio::test]
async fn queries_never_cross_address_families() {
    // GIVEN a contained entry in each family
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "192.0.2.1", None).await;
    seed_entries(
        &ctx.db,
        "192.0.2.1",
        &[entry("192.0.2.0/24", GeofeedClaim::Contained, false)],
    )
    .await;
    seed_result(&ctx.db, "2001:db8::1", None).await;
    seed_entries(
        &ctx.db,
        "2001:db8::1",
        &[entry("2001:db8::/64", GeofeedClaim::Contained, false)],
    )
    .await;

    // WHEN querying the v4 range
    let (_, body) = lookup(ctx.db.clone(), "192.0.2.0/24").await;
    // THEN only the v4 entry surfaces
    assert!(body.contains("192.0.2.0/24"));
    assert!(!body.contains("2001:db8::/64"));

    // AND WHEN querying the v6 range
    let (_, body) = lookup(ctx.db.clone(), "2001:db8::/64").await;
    // THEN only the v6 entry surfaces — inet containment never crosses address
    // families, so the other family can never match
    assert!(body.contains("2001:db8::/64"));
    assert!(!body.contains("192.0.2.0/24"));
}

#[tokio::test]
async fn results_are_capped_with_a_truncation_note() {
    // GIVEN one row more than the app's 200-row display cap, all covering the
    // same queried address
    let ctx = fresh_db().await;
    seed_result(&ctx.db, "192.0.4.1", None).await;
    let entries: Vec<NewGeofeedEntry> = (0..201u32)
        .map(|i| NewGeofeedEntry {
            prefix: "10.0.0.0/24".parse().unwrap(),
            claim: GeofeedClaim::Contained,
            sig_claim: GeofeedClaim::NotApplicable,
            alpha2code: Some("US".to_string()),
            region: None,
            city: None,
            postal_code: None,
            line_number: i64::from(i) + 1,
            repaired: false,
        })
        .collect();
    seed_entries(&ctx.db, "192.0.4.1", &entries).await;

    // WHEN querying an address all the prefixes cover
    let (status, body) = lookup(ctx.db.clone(), "10.0.0.1").await;

    // THEN exactly the cap is rendered, with the truncation note and summary
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Contained Geofeed Entries (200)"));
    assert!(body.contains("Showing the first 200 entries; more may exist."));
    assert!(body.contains("data-summary=\"200 contained geofeed entries (truncated)\""));
}

#[tokio::test]
async fn nothing_found_anywhere_is_an_error_fragment() {
    let ctx = fresh_db().await;

    // GIVEN a range with no rows in any store
    // WHEN queried
    let (status, body) = lookup(ctx.db.clone(), "240.0.0.1").await;
    // THEN the swap-able error fragment explains the absence
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"error\""));
    assert!(body.contains("No contained geofeed entries or recorded problems"));
    // AND hands the visitor to the RDAP Explorer to find the geofeed
    assert!(body.contains("Query RDAP to find the geofeed."));
    assert!(body.contains("href=\"/rdap-explorer?query=240.0.0.1&#38;type=auto\""));
}

#[tokio::test]
async fn nothing_found_hands_a_cidr_over_unchanged() {
    let ctx = fresh_db().await;

    // GIVEN a CIDR with no rows in any store
    // WHEN queried
    let (status, body) = lookup(ctx.db.clone(), "192.0.2.0/24").await;
    // THEN the handoff carries the entered block as typed, auto-detected
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Query RDAP to find the geofeed."));
    assert!(
        body.contains("href=\"/rdap-explorer?query=192.0.2.0%2F24&#38;type=auto\""),
        "got: {body}"
    );
}

#[tokio::test]
async fn nothing_found_hands_an_ipv6_address_over() {
    let ctx = fresh_db().await;

    // GIVEN an IPv6 address with no rows in any store
    // WHEN queried
    let (status, body) = lookup(ctx.db.clone(), "2001:db8::1").await;
    // THEN the handoff queries it in the explorer
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Query RDAP to find the geofeed."));
    assert!(
        body.contains("href=\"/rdap-explorer?query=2001%3Adb8%3A%3A1&#38;type=auto\""),
        "got: {body}"
    );
}

#[tokio::test]
async fn nothing_found_hands_an_ipv4_mapped_v6_address_over_verbatim() {
    let ctx = fresh_db().await;

    // GIVEN an IPv4-mapped IPv6 address with no rows in any store
    // WHEN queried
    let (status, body) = lookup(ctx.db.clone(), "::ffff:192.0.2.1").await;
    // THEN the handoff keeps the mapped form as typed — the explorer's
    // auto-detect sees a v6 address, matching the app's own family model
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Query RDAP to find the geofeed."));
    assert!(
        body.contains("href=\"/rdap-explorer?query=%3A%3Affff%3A192.0.2.1&#38;type=auto\""),
        "got: {body}"
    );
}

#[tokio::test]
async fn user_level_failures_render_error_fragments() {
    let ctx = fresh_db().await;

    // GIVEN invalid inputs
    for q in ["", "   ", "not a resource", "AS65551", "192.0.2.0/33"] {
        let (status, body) = lookup(ctx.db.clone(), q).await;
        // THEN each is a 200 error fragment
        assert_eq!(status, StatusCode::OK, "query {q:?}");
        assert!(body.contains("data-status=\"error\""), "query {q:?}");
        // AND none offers an RDAP handoff — there is no resource to hand over
        assert!(!body.contains("rdap_query_link"), "query {q:?}");
    }
}

#[tokio::test]
async fn lookup_without_a_database_reports_not_configured() {
    // GIVEN a router with no database handle
    let app = geofeeds::router("/", None, "/rdap-explorer", "/my-ip", None);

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

    // AND the lookup endpoint answers with a swap-able error fragment
    let app = geofeeds::router("/", None, "/rdap-explorer", "/my-ip", None);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/geofeeds?query=8.8.8.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.contains("not configured"),
        "lookup without a db must swap in a not-configured error fragment"
    );
    // AND that fragment offers no RDAP handoff: the failure is the missing
    // configuration, not an unknown resource
    assert!(!body.contains("rdap_query_link"));
}

#[tokio::test]
async fn lookup_always_returns_a_fragment_even_for_weird_query_strings() {
    let ctx = fresh_db().await;
    let app = geofeeds::router("/", Some(ctx.db), "/rdap-explorer", "/my-ip", None);

    // GIVEN a malformed percent-encoding in the query string
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/geofeeds?query=%zz")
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

// --- /files/{name} — daily export serving -------------------------------

/// A uniquely-named scratch export dir containing `files` (name → content).
fn export_dir(files: &[(&str, &str)]) -> std::path::PathBuf {
    // A process-global counter keeps concurrent tests from ever landing on the
    // same path, even when the clock repeats a value under load.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "geofeeds-app-test-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    ));
    std::fs::create_dir_all(&dir).expect("create export dir");
    for (name, content) in files {
        std::fs::write(dir.join(name), content).expect("write export file");
    }
    dir
}

/// Issue a GET /files/<name> against a router with `export_dir` configured.
async fn fetch_file(export_dir: Option<std::path::PathBuf>, uri: &str) -> axum::response::Response {
    let app = geofeeds::router("/", None, "/rdap-explorer", "/my-ip", export_dir);
    app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn export_file_is_served_with_geofeed_media_type() {
    // GIVEN an export dir holding today's dated CSV
    let dir = export_dir(&[(
        "geofeed-2026-12-14.csv",
        "192.0.2.0/24,US,US-CA,Mountain View,94043\n",
    )]);

    // WHEN the file is requested
    let resp = fetch_file(Some(dir.clone()), "/files/geofeed-2026-12-14.csv").await;

    // THEN it comes back as an RFC 8805 attachment, cacheable forever
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "application/vnd.geofeed+csv"
    );
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap(),
        "attachment; filename=\"geofeed-2026-12-14.csv\""
    );
    assert!(
        resp.headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8(body.to_vec()).unwrap(),
        "192.0.2.0/24,US,US-CA,Mountain View,94043\n"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn export_route_rejects_traversal_and_foreign_names() {
    // GIVEN an export dir with a secret that must never be reachable
    let dir = export_dir(&[("secret.txt", "top secret")]);

    // WHEN traversal and foreign names are requested
    for uri in [
        "/files/..%2Fsecret.txt",
        "/files/%2e%2e%2fsecret.txt",
        "/files/secret.txt",
        "/files/geofeed-2026-1-2.csv",
        "/files/geofeed-2026-13-01.csv",
        "/files/geofeed-2026-12-14.csvx",
    ] {
        let resp = fetch_file(Some(dir.clone()), uri).await;
        // THEN each is a bare 404
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "uri {uri}");
    }
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn export_route_404s_for_missing_file_and_unconfigured_dir() {
    // GIVEN a valid name whose file does not exist
    let dir = export_dir(&[]);
    let resp = fetch_file(Some(dir.clone()), "/files/geofeed-2026-12-14.csv").await;
    // THEN it is a 404
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(&dir).expect("cleanup");

    // AND with no export dir configured at all
    let resp = fetch_file(None, "/files/geofeed-2026-12-14.csv").await;
    // THEN it is also a 404
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[cfg(unix)]
#[tokio::test]
async fn export_route_refuses_a_symlinked_file() {
    // GIVEN a valid export name that is a symlink to something else
    let dir = export_dir(&[]);
    let outside =
        std::env::temp_dir().join(format!("geofeeds-app-outside-{}.txt", std::process::id()));
    std::fs::write(&outside, "not a geofeed").expect("write target");
    std::os::unix::fs::symlink(&outside, dir.join("geofeed-2026-12-14.csv")).expect("symlink");

    // WHEN the file is requested
    let resp = fetch_file(Some(dir.clone()), "/files/geofeed-2026-12-14.csv").await;

    // THEN it is a 404 rather than the symlink's target
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(&dir).expect("cleanup");
    std::fs::remove_file(&outside).expect("cleanup target");
}

// --- How-to-use download link (resolved from the export manifest) -----

/// A well-formed manifest body for the given file/day/count.
fn manifest(file: &str, day: &str, rows: u64) -> String {
    format!(
        r#"{{"file":"{file}","day":"{day}","rows":{rows},"bytes":207341,"generated_at":"2026-12-14T06:00:00+00:00"}}"#
    )
}

/// Issue a GET / and return the rendered page body.
async fn fetch_index(db: Option<db::Db>, export_dir: Option<std::path::PathBuf>) -> String {
    let app = geofeeds::router("/", db, "/rdap-explorer", "/my-ip", export_dir);
    let resp = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&body).to_string()
}

#[tokio::test]
async fn page_links_the_newest_published_export() {
    let ctx = fresh_db().await;
    // GIVEN two published days
    let dir = export_dir(&[
        ("geofeed-2026-12-12.csv", "192.0.2.0/24,US,,,\n"),
        (
            "geofeed-2026-12-12.meta.json",
            &manifest("geofeed-2026-12-12.csv", "2026-12-12", 111),
        ),
        ("geofeed-2026-12-14.csv", "198.51.100.0/24,DE,,,\n"),
        (
            "geofeed-2026-12-14.meta.json",
            &manifest("geofeed-2026-12-14.csv", "2026-12-14", 5757),
        ),
    ]);

    // WHEN the page is rendered
    let body = fetch_index(Some(ctx.db), Some(dir.clone())).await;

    // THEN the How-to-use panel links the newest dated file, labelled with
    // its row count
    assert!(
        body.contains("href=\"/files/geofeed-2026-12-14.csv\""),
        "expected the newest export href in the page"
    );
    assert!(body.contains("5757 contained prefixes"), "{body}");
    // AND the older day is not linked
    assert!(
        !body.contains("geofeed-2026-12-12"),
        "the older export must not be linked"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn page_hides_the_download_line_without_a_manifest() {
    let ctx = fresh_db().await;
    // GIVEN a committed CSV that was never published (no manifest)
    let dir = export_dir(&[("geofeed-2026-12-14.csv", "192.0.2.0/24,US,,,\n")]);

    // WHEN the page is rendered
    let body = fetch_index(Some(ctx.db), Some(dir.clone())).await;

    // THEN there is no download link at all
    assert!(
        !body.contains("/files/"),
        "an unpublished CSV must not produce a link"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn not_configured_page_shows_no_download_link() {
    // GIVEN a published export but no database
    let dir = export_dir(&[
        ("geofeed-2026-12-14.csv", "192.0.2.0/24,US,,,\n"),
        (
            "geofeed-2026-12-14.meta.json",
            &manifest("geofeed-2026-12-14.csv", "2026-12-14", 1),
        ),
    ]);

    // WHEN the page is rendered
    let body = fetch_index(None, Some(dir.clone())).await;

    // THEN the not-configured page renders and carries no export link
    assert!(body.contains("Not configured"));
    assert!(!body.contains("/files/"), "{body}");
    std::fs::remove_dir_all(&dir).expect("cleanup");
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

    // WHEN the explorer page is rendered
    let body = home(
        geofeeds::router("/", Some(ctx.db.clone()), "/rdap-explorer", "/my-ip", None),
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
        geofeeds::router("/gf", Some(ctx.db), "/rdap-explorer", "/addr", None),
        "/gf",
    )
    .await;
    assert!(body.contains("const MY_IP_API = '/addr/api/ip';"));
}

#[tokio::test]
async fn how_to_use_panel_legends_the_copy_icon() {
    // GIVEN the explorer page
    let ctx = fresh_db().await;
    let body = home(
        geofeeds::router("/", Some(ctx.db), "/rdap-explorer", "/my-ip", None),
        "/",
    )
    .await;

    // THEN the How-to-use panel shows the copy icon in its legend ...
    assert!(body.contains("class=\"copy-icon info_text\""));
    // ... and says where the icons appear in the results
    assert!(body.contains("copy icon next to the value it copies"));
    assert!(body.contains("inside its parentheses"));
}

#[tokio::test]
async fn my_ip_api_at_the_root_base_has_no_doubled_slash() {
    // GIVEN a my-ip base of exactly "/"
    let ctx = fresh_db().await;

    // WHEN the explorer page is rendered
    let body = home(
        geofeeds::router("/", Some(ctx.db), "/rdap-explorer", "/", None),
        "/",
    )
    .await;

    // THEN the composed URL is "/api/ip", not "//api/ip"
    assert!(body.contains("const MY_IP_API = '/api/ip';"));
    assert!(!body.contains("//api/ip"));
}
