//! Integration tests for the PSL Extractor's HTMX extract endpoint against a
//! real Postgres (via `db::testutil`), covering every rule shape (plain,
//! wildcard, exception), the eTLD-only case, and the input-validation errors.
//! Run with `cargo test -p psl-explorer` (the dev-dependency enables
//! `db/testutil`; the workspace gate `just test` covers it too).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use db::psl::{self, NewPslEntry};
use db::testutil::fresh_db;
use http_body_util::BodyExt;
use tower::ServiceExt;

/// Seed the table with one entry per rule shape plus an IDN TLD.
async fn seed(db: &db::Db) {
    let lines = ["com", "co.uk", "*.ck", "!www.ck", "рф"];
    let entries: Vec<NewPslEntry> = lines
        .iter()
        .filter_map(|l| NewPslEntry::from_entry(l))
        .collect();
    let n = psl::replace_all(db, &entries, "TEST_VERSION", "TEST_COMMIT")
        .await
        .expect("replace_all");
    assert_eq!(n, 5);
}

/// The value of every `data-copy` attribute in a fragment, in document order.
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

/// The contents of the `<td>` that follows the given `data_key` label.
fn cell(body: &str, key: &str) -> String {
    let marker = format!(">{}</td>", key);
    let start = body
        .find(&marker)
        .unwrap_or_else(|| panic!("no row for {key}"));
    let rest = &body[start + marker.len()..].trim_start();
    let open_end = rest
        .find('>')
        .unwrap_or_else(|| panic!("no <td> after {key}"))
        + 1;
    let cell = &rest[open_end..];
    cell[..cell
        .find("</td>")
        .unwrap_or_else(|| panic!("unclosed <td> after {key}"))]
        .to_string()
}

/// Issue a GET /api/extract?name=<query> against a fresh router on `db`.
async fn extract(db: db::Db, query: &str) -> (StatusCode, String) {
    let app = psl_explorer::router("/", Some(db), "/rdap-explorer");
    let qs = form_urlencoded::Serializer::new(String::new())
        .append_pair("name", query)
        .finish();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/extract?{qs}"))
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
async fn extract_resolves_every_rule_shape() {
    // GIVEN a table seeded with plain, wildcard, exception, and IDN entries
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // AND a plain multi-label suffix match
    let (status, body) = extract(ctx.db.clone(), "foo.example.co.uk").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"ok\""));
    assert!(body.contains("co.uk"));
    assert!(body.contains("example.co.uk"));
    assert!(body.contains("Plain suffix"));
    assert!(body.contains("TEST_VERSION"));
    assert!(body.contains("TEST_COMMIT"));

    // AND a wildcard match: `*.ck` makes `a.ck` the suffix of `b.a.ck`
    let (status, body) = extract(ctx.db.clone(), "b.a.ck").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-suffix=\"a.ck\""));
    assert!(body.contains("*.ck"));
    assert!(body.contains("Wildcard"));

    // AND an exception overriding the wildcard
    let (status, body) = extract(ctx.db.clone(), "www.ck").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-suffix=\"ck\""));
    assert!(body.contains("!www.ck"));
    assert!(body.contains("Exception"));

    // AND a Unicode query normalized to A-labels
    let (status, body) = extract(ctx.db.clone(), "test.рф").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("xn--p1ai"));
    assert!(body.contains("test.xn--p1ai"));

    // AND a name that IS the public suffix: no registrable domain
    let (status, body) = extract(ctx.db.clone(), "com").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("none — the name is itself a public suffix"));
}

#[tokio::test]
async fn extract_reports_user_level_failures_as_error_fragments() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN the name is outside the list
    let (status, body) = extract(ctx.db.clone(), "example.unknown").await;
    // THEN it is a 200 error fragment (so the swap always shows something)
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("data-status=\"error\""));
    assert!(body.contains("No public suffix found"));

    // AND an empty name is rejected with a clear message
    let (status, body) = extract(ctx.db.clone(), "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Enter a domain name"));

    // AND an overlong name is rejected
    let long = format!("{}.com", "a".repeat(250));
    let (status, body) = extract(ctx.db.clone(), &long).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("too long"));

    // AND a non-domain is rejected as invalid IDNA
    let (status, body) = extract(ctx.db.clone(), "not a domain!!").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("not a valid domain"));
}

#[tokio::test]
async fn extract_always_returns_a_fragment_even_for_weird_query_strings() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN the query string carries a raw percent-escape (serde_urlencoded
    // passes it through literally; the handler's defensive
    // `Result<Query<_>, QueryRejection>` signature guarantees that even a
    // future extractor rejection renders a fragment rather than a bare 400)
    let app = psl_explorer::router("/", Some(ctx.db), "/rdap-explorer");
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/extract?name=%zz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN the response is a 200 error fragment (never a bare text/plain 4xx)
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("data-status=\"error\""));
    assert!(body.contains("error_text"));
}

#[tokio::test]
async fn explorer_page_renders() {
    // GIVEN a router with a connected (empty) database
    let ctx = fresh_db().await;
    let app = psl_explorer::router("/", Some(ctx.db), "/rdap-explorer");

    // WHEN the explorer page is requested
    let resp = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    // THEN the full page renders with the app chrome
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("psl extractor"));
    assert!(html.contains("id=\"extract-btn\""));
    assert!(html.contains("id=\"psl-results\""));
    assert!(html.contains("No queries yet."));
}

#[tokio::test]
async fn unconfigured_router_renders_a_not_configured_page() {
    // GIVEN a router with no database handle
    let app = psl_explorer::router("/psl-explorer", None, "/rdap-explorer");

    // WHEN the explorer page is requested
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/psl-explorer")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN it renders the "not configured" page rather than a 404
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("Not configured"));
    assert!(html.contains("DATABASE_URL"));
}

#[tokio::test]
async fn unconfigured_extract_reports_a_not_configured_fragment() {
    // GIVEN a router with no database handle
    let app = psl_explorer::router("/", None, "/rdap-explorer");

    // WHEN a lookup is requested
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/extract?name=example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN it is a 200 error fragment explaining the missing configuration
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("data-status=\"error\""));
    assert!(html.contains("not configured"));
    assert!(html.contains("DATABASE_URL"));
}

#[tokio::test]
async fn extract_renders_rdap_links_for_suffix_and_registrable() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN a name with both a suffix and a registrable domain is resolved
    let (_status, body) = extract(ctx.db.clone(), "foo.example.co.uk").await;

    // THEN the suffix link uses the BARE suffix (no leading dot) so the
    // bootstrap sends it to IANA's TLD record rather than the registry.
    // (askama escapes the `&` separator to `&#38;`, which the browser
    // decodes back to `&` when following the link.)
    assert!(body.contains("href=\"/rdap-explorer?query=co.uk&#38;type=domain\""));
    assert!(!body.contains("query=.co.uk"));
    // AND the registrable link points at the registrable domain
    assert!(body.contains("href=\"/rdap-explorer?query=example.co.uk&#38;type=domain\""));
    // AND both carry the rdap_query_link class
    assert_eq!(body.matches("class=\"rdap_query_link\"").count(), 2);
}

#[tokio::test]
async fn extract_suffix_only_query_renders_only_the_suffix_rdap_link() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN the queried name is itself the public suffix (no registrable domain)
    let (_status, body) = extract(ctx.db.clone(), "com").await;

    // THEN the suffix link is present but there is no registrable RDAP link
    assert!(body.contains("href=\"/rdap-explorer?query=com&#38;type=domain\""));
    assert_eq!(body.matches("class=\"rdap_query_link\"").count(), 1);
    assert!(body.contains("none — the name is itself a public suffix"));
}

#[tokio::test]
async fn extract_rdap_links_honour_a_custom_rdap_base() {
    // GIVEN a router mounted with a non-default RDAP base
    let ctx = fresh_db().await;
    seed(&ctx.db).await;
    let app = psl_explorer::router("/", Some(ctx.db), "/my-rdap");

    // WHEN a lookup is requested
    let qs = form_urlencoded::Serializer::new(String::new())
        .append_pair("name", "example.co.uk")
        .finish();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/extract?{qs}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN both links are built against the custom base
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("href=\"/my-rdap?query=co.uk&#38;type=domain\""));
    assert!(body.contains("href=\"/my-rdap?query=example.co.uk&#38;type=domain\""));
}

#[tokio::test]
async fn copy_buttons_trail_their_values_outside_the_rdap_parens() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN a name with a suffix and a registrable domain is resolved
    let (_status, body) = extract(ctx.db.clone(), "foo.example.co.uk").await;

    // THEN exactly the three requested fields are copyable, in row order
    assert_eq!(
        copied_values(&body),
        vec!["foo.example.co.uk", "co.uk", "example.co.uk"]
    );
    // AND every button carries its aria-label
    assert!(body.contains("aria-label=\"Copy normalized name to clipboard\""));
    assert!(body.contains("aria-label=\"Copy public suffix to clipboard\""));
    assert!(body.contains("aria-label=\"Copy registrable domain to clipboard\""));
    // AND the icon trails the value it copies in each row — index order, so
    // a cosmetic whitespace change in the template doesn't break it
    let normalized = cell(&body, "Normalized (A-labels)");
    assert!(
        normalized.find("foo.example.co.uk").unwrap() < normalized.find("<button").unwrap(),
        "{normalized}"
    );
    let suffix = cell(&body, "Public suffix (eTLD)");
    assert!(
        suffix.find("co.uk").unwrap() < suffix.find("<button").unwrap(),
        "{suffix}"
    );
    let registrable = cell(&body, "Registrable domain (eTLD+1)");
    assert!(
        registrable.find("example.co.uk").unwrap() < registrable.find("<button").unwrap(),
        "{registrable}"
    );

    // AND in the suffix and registrable rows the button comes BEFORE the
    // ( RDAP ) parens — never inside them
    assert!(suffix.find("<button").unwrap() < suffix.find("rdap_query_suffix").unwrap());
    assert!(registrable.find("<button").unwrap() < registrable.find("rdap_query_suffix").unwrap());
}

#[tokio::test]
async fn a_suffix_only_result_has_no_copy_button_on_the_none_row() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN the queried name is itself the public suffix
    let (_status, body) = extract(ctx.db.clone(), "com").await;

    // THEN only the normalized name and the suffix are copyable
    assert_eq!(copied_values(&body), vec!["com", "com"]);
    // AND the "none" registrable row carries no button at all
    let registrable = cell(&body, "Registrable domain (eTLD+1)");
    assert!(registrable.contains("none — the name is itself a public suffix"));
    assert!(!registrable.contains("<button"));
}

#[tokio::test]
async fn every_copy_button_carries_exactly_one_copyable_value() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN a full result is rendered
    let (_status, body) = extract(ctx.db.clone(), "foo.example.co.uk").await;

    // THEN the button count matches the extracted data-copy count: no button
    // without a value, no value without a button
    assert_eq!(
        body.matches("class=\"copy_btn\"").count(),
        copied_values(&body).len()
    );
    // AND no button copies an empty string — a button that copies nothing
    // would be counted by both sides of the check above
    assert!(
        copied_values(&body).iter().all(|v| !v.is_empty()),
        "a copy button carried an empty value"
    );

    // AND an error fragment carries no copy buttons either
    let (_status, body) = extract(ctx.db.clone(), "example.unknown").await;
    assert!(!body.contains("copy_btn"));
}

#[tokio::test]
async fn a_unicode_query_copies_the_alabel_forms_not_the_ulabels() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    seed(&ctx.db).await;

    // WHEN a Unicode name is resolved
    let (_status, body) = extract(ctx.db.clone(), "test.рф").await;

    // THEN every copied value is the normalized A-label form — the icon
    // copies what was matched, not what was typed
    assert_eq!(
        copied_values(&body),
        vec!["test.xn--p1ai", "xn--p1ai", "test.xn--p1ai"]
    );
    // AND no button carries the U-label
    assert!(copied_values(&body).iter().all(|v| v.is_ascii()));
}

#[tokio::test]
async fn how_to_use_panel_legends_the_copy_icon() {
    // GIVEN the explorer page
    let ctx = fresh_db().await;
    let app = psl_explorer::router("/", Some(ctx.db), "/rdap-explorer");
    let resp = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&bytes);

    // THEN the How-to-use panel shows the copy icon in its legend
    assert!(html.contains("class=\"copy-icon info_text\""));
}
