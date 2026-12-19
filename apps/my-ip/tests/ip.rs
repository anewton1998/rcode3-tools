//! Integration tests for `GET /api/ip`, driving the router with one-shot
//! requests. Covers the header path, the socket fallback, the no-address
//! error, and mounting both at `/` and under a base path.

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use std::net::SocketAddr;
use tower::ServiceExt;

/// Send a prepared request against `app` and split the response into its
/// status, headers, and JSON body.
async fn send(app: Router, req: Request<Body>) -> (StatusCode, HeaderMap, serde_json::Value) {
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&body)
        .unwrap_or_else(|e| panic!("body is not JSON ({e}): {}", String::from_utf8_lossy(&body)));
    (status, headers, json)
}

/// GET `path` against `app`, optionally setting one or more
/// `X-Forwarded-For` headers and a socket peer address.
async fn get(
    app: Router,
    path: &str,
    forwarded: &[&str],
    peer: Option<SocketAddr>,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let mut builder = Request::builder().uri(path);
    for value in forwarded {
        builder = builder.header("x-forwarded-for", *value);
    }
    let mut req = builder.body(Body::empty()).unwrap();
    if let Some(peer) = peer {
        req.extensions_mut().insert(ConnectInfo(peer));
    }

    send(app, req).await
}

/// Assert the common success shape: JSON, `no-store`, and the expected fields.
fn assert_ok(
    status: StatusCode,
    headers: &HeaderMap,
    body: &serde_json::Value,
    ip: &str,
    source: &str,
) {
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers[axum::http::header::CONTENT_TYPE],
        "application/json"
    );
    assert_eq!(headers[axum::http::header::CACHE_CONTROL], "no-store");
    assert_eq!(body["ip"], ip);
    assert_eq!(body["source"], source);
}

#[tokio::test]
async fn header_present_reports_the_forwarded_address() {
    // GIVEN a request carrying a single forwarded address and a different peer
    let (status, headers, body) = get(
        my_ip::router("/"),
        "/api/ip",
        &["203.0.113.7"],
        Some("127.0.0.1:54321".parse().unwrap()),
    )
    .await;

    // THEN the header wins over the socket, as IPv4
    assert_ok(status, &headers, &body, "203.0.113.7", "x-forwarded-for");
    assert_eq!(body["version"], 4);
}

#[tokio::test]
async fn header_chain_reports_the_leftmost_address() {
    // GIVEN a chain of proxy hops behind an unusable first entry
    let (status, headers, body) = get(
        my_ip::router("/"),
        "/api/ip",
        &["unknown, 203.0.113.7, 10.0.0.1"],
        Some("127.0.0.1:54321".parse().unwrap()),
    )
    .await;

    // THEN the first usable entry is reported
    assert_ok(status, &headers, &body, "203.0.113.7", "x-forwarded-for");
}

#[tokio::test]
async fn multiple_header_instances_use_the_first_usable_one() {
    // GIVEN two separate `X-Forwarded-For` headers, the first of them garbage
    let (status, headers, body) = get(
        my_ip::router("/"),
        "/api/ip",
        &["not-an-ip", "198.51.100.9"],
        Some("127.0.0.1:54321".parse().unwrap()),
    )
    .await;

    // THEN the parseable one is still found across the header instances
    assert_ok(status, &headers, &body, "198.51.100.9", "x-forwarded-for");
}

#[tokio::test]
async fn non_utf8_header_falls_back_to_the_socket() {
    // GIVEN a forwarded header whose bytes are not valid UTF-8
    let mut req = Request::builder()
        .uri("/api/ip")
        .header(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff\xfe not an ip").unwrap(),
        )
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(
        "198.51.100.42:43210".parse::<SocketAddr>().unwrap(),
    ));

    // WHEN the endpoint is called
    let (status, headers, body) = send(my_ip::router("/"), req).await;

    // THEN the unusable header is skipped and the socket peer is reported
    assert_ok(status, &headers, &body, "198.51.100.42", "socket");
}

#[tokio::test]
async fn a_usable_header_still_wins_over_a_non_utf8_one() {
    // GIVEN a non-UTF-8 header instance followed by a usable one
    let mut req = Request::builder()
        .uri("/api/ip")
        .header(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        )
        .header("x-forwarded-for", "203.0.113.7")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo("127.0.0.1:1".parse::<SocketAddr>().unwrap()));

    // WHEN the endpoint is called
    let (status, headers, body) = send(my_ip::router("/"), req).await;

    // THEN the scan across header instances still finds the usable address
    assert_ok(status, &headers, &body, "203.0.113.7", "x-forwarded-for");
}

#[tokio::test]
async fn ipv6_header_reports_version_six() {
    // GIVEN an IPv6 forwarded address with a port suffix
    let (status, headers, body) = get(
        my_ip::router("/"),
        "/api/ip",
        &["[2001:db8::1]:8080"],
        Some("127.0.0.1:54321".parse().unwrap()),
    )
    .await;

    // THEN the address is canonicalized and reported as IPv6
    assert_ok(status, &headers, &body, "2001:db8::1", "x-forwarded-for");
    assert_eq!(body["version"], 6);
}

#[tokio::test]
async fn absent_header_falls_back_to_the_socket_peer() {
    // GIVEN a request with no forwarded header but a known peer address
    let (status, headers, body) = get(
        my_ip::router("/"),
        "/api/ip",
        &[],
        Some("198.51.100.42:43210".parse().unwrap()),
    )
    .await;

    // THEN the socket peer is reported
    assert_ok(status, &headers, &body, "198.51.100.42", "socket");
    assert_eq!(body["version"], 4);
}

#[tokio::test]
async fn unusable_header_still_falls_back_to_the_socket_peer() {
    // GIVEN a forwarded header that carries no parseable address
    let (status, headers, body) = get(
        my_ip::router("/"),
        "/api/ip",
        &["unknown, unknown"],
        Some("198.51.100.42:43210".parse().unwrap()),
    )
    .await;

    // THEN the socket peer is reported instead
    assert_ok(status, &headers, &body, "198.51.100.42", "socket");
}

#[tokio::test]
async fn no_header_and_no_connect_info_is_a_bad_request() {
    // GIVEN a request with neither a forwarded header nor connect info
    // (a host that merged the router without connect-info plumbing)
    let (status, headers, body) = get(my_ip::router("/"), "/api/ip", &[], None).await;

    // THEN the request is rejected, still uncacheable
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(headers[axum::http::header::CACHE_CONTROL], "no-store");
    assert_eq!(body["error"], "no source address");
}

#[tokio::test]
async fn nested_under_a_base_path() {
    // GIVEN the router mounted at /my-ip
    let app = my_ip::router("/my-ip");

    // WHEN the endpoint is called through the base path
    let (status, headers, body) = get(
        app,
        "/my-ip/api/ip",
        &["203.0.113.7"],
        Some("127.0.0.1:1".parse().unwrap()),
    )
    .await;

    // THEN it resolves
    assert_ok(status, &headers, &body, "203.0.113.7", "x-forwarded-for");
}

#[tokio::test]
async fn unknown_paths_are_not_found() {
    // GIVEN the router mounted at /my-ip
    let app = my_ip::router("/my-ip");

    // WHEN the un-prefixed endpoint, and an unrelated path, are requested
    let bare = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/ip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let other = app
        .oneshot(
            Request::builder()
                .uri("/my-ip/nope")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN both miss the route
    assert_eq!(bare.status(), StatusCode::NOT_FOUND);
    assert_eq!(other.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_get_is_served() {
    // GIVEN the endpoint
    // WHEN it is POSTed to
    let resp = my_ip::router("/")
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/ip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // THEN the method is not allowed
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
}
