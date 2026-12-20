//! my-ip — reports the source IP address of the caller.
//!
//! One JSON endpoint, `GET {base}/api/ip`, that resolves the address the
//! request came from: the leftmost usable `X-Forwarded-For` entry when the
//! header is present, otherwise the TCP socket peer. The other rcode3 apps
//! call it from the browser to learn the user's public address, which the
//! page itself cannot observe.

use axum::{
    Json, Router,
    extract::{ConnectInfo, Request},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::Level;

/// Path of the source-address endpoint, relative to the app's mount base.
///
/// Exported so consumers that build the full URL from a mount base share one
/// source of truth instead of hardcoding the suffix.
pub const API_PATH: &str = "/api/ip";

/// Which input a resolved address came from.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    /// The leftmost usable `X-Forwarded-For` entry.
    XForwardedFor,

    /// The peer address of the TCP connection.
    Socket,
}

/// JSON body of a successful `GET /api/ip`.
#[derive(Serialize, Debug)]
pub struct SourceIp {
    /// The caller's address in canonical string form.
    pub ip: IpAddr,

    /// Which input produced the address.
    pub source: Source,

    /// Address family: 4 or 6.
    pub version: u8,
}

/// JSON body of a failed `GET /api/ip`.
#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

impl SourceIp {
    fn new(ip: IpAddr, source: Source) -> Self {
        let version = match ip {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 6,
        };
        Self {
            ip,
            source,
            version,
        }
    }
}

/// Parse the leftmost usable address out of an `X-Forwarded-For` value.
///
/// Tokens are trimmed; empty tokens and `unknown` (any case) are skipped, so
/// proxy chains like `unknown, 203.0.113.7` still yield the address.
pub fn first_forwarded(value: &str) -> Option<IpAddr> {
    value
        .split(',')
        .find_map(|token| parse_address(token.trim()))
}

/// Parse a single address token, tolerating brackets, a port suffix and an
/// IPv6 zone identifier.
fn parse_address(token: &str) -> Option<IpAddr> {
    if token.is_empty() || token.eq_ignore_ascii_case("unknown") {
        return None;
    }

    // Bracketed IPv6: `[addr]` or `[addr]:port`. A missing `]` is tolerated.
    if let Some(stripped) = token.strip_prefix('[') {
        let inner = match stripped.split_once(']') {
            Some((addr, _)) => addr,
            None => stripped,
        };
        return parse_bare(inner);
    }

    parse_bare(token)
}

/// Parse an unbracketed token: a plain address, one carrying a `%zone`, or
/// an IPv4 address with a `:port` suffix.
fn parse_bare(token: &str) -> Option<IpAddr> {
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some(ip);
    }

    // A zone identifier (`fe80::1%eth0`) is not part of `IpAddr`.
    if let Some((addr, _)) = token.split_once('%')
        && let Ok(ip) = addr.parse::<IpAddr>()
    {
        return Some(ip);
    }

    // IPv4 with a port suffix (`1.2.3.4:5678`).
    token.parse::<SocketAddr>().map(|sock| sock.ip()).ok()
}

/// Answer with the caller's source address, or 400 when none can be resolved.
async fn source_ip(req: Request) -> Response {
    let forwarded = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(first_forwarded);

    // `Option`-style lookup so a host that merges this router without
    // connect-info plumbing degrades to a 400 instead of failing the request.
    let resolved = forwarded.map(|ip| (ip, Source::XForwardedFor)).or_else(|| {
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| (info.0.ip(), Source::Socket))
    });

    match resolved {
        Some((ip, source)) => {
            tracing::debug!(%ip, ?source, "resolved source address");
            (
                [(header::CACHE_CONTROL, "no-store")],
                Json(SourceIp::new(ip, source)),
            )
                .into_response()
        }
        None => {
            tracing::debug!("no source address available");
            (
                StatusCode::BAD_REQUEST,
                [(header::CACHE_CONTROL, "no-store")],
                Json(ErrorBody {
                    error: "no source address",
                }),
            )
                .into_response()
        }
    }
}

fn normalize_base(base: &str) -> String {
    let mut b = base.trim().to_string();
    if !b.starts_with('/') {
        b.insert(0, '/');
    }
    while b.len() > 1 && b.ends_with('/') {
        b.pop();
    }
    b
}

/// Build the my-ip router, mounted at `base`.
pub fn router(base: &str) -> Router {
    let base = normalize_base(base);

    // Logged at DEBUG, not INFO: the other apps poll this endpoint, and an
    // INFO line per poll would dominate the gateway's logs.
    let app = Router::new().route(API_PATH, get(source_ip)).layer(
        TraceLayer::new_for_http()
            .make_span_with(DefaultMakeSpan::new().level(Level::DEBUG))
            .on_response(DefaultOnResponse::new().level(Level::DEBUG)),
    );

    if base == "/" {
        app
    } else {
        Router::new().nest(&base, app)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_forwarded_accepts_a_single_ipv4() {
        // GIVEN a single-address header
        let header = "203.0.113.7";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN it is that address
        assert_eq!(ip, Some("203.0.113.7".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_takes_the_leftmost_entry_of_a_chain() {
        // GIVEN a client-behind-proxies chain
        let header = "203.0.113.7, 10.0.0.1, 192.168.1.1";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN it is the original client, not a proxy hop
        assert_eq!(ip, Some("203.0.113.7".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_skips_unknown_and_empty_tokens() {
        // GIVEN a chain whose leading entries are unusable
        let header = " unknown ,  , 198.51.100.9";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN the first real address wins
        assert_eq!(ip, Some("198.51.100.9".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_accepts_plain_ipv6() {
        // GIVEN a bare IPv6 header
        let header = "2001:db8::1";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN it parses as IPv6
        assert_eq!(ip, Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_strips_an_ipv6_zone() {
        // GIVEN a link-local address carrying a zone identifier
        let header = "fe80::1%eth0";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN the zone is dropped and the address parses
        assert_eq!(ip, Some("fe80::1".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_strips_an_ipv4_port_suffix() {
        // GIVEN an IPv4 address with a port suffix
        let header = "1.2.3.4:5678";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN only the address is kept
        assert_eq!(ip, Some("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_strips_brackets_and_port_from_ipv6() {
        // GIVEN a bracketed IPv6 address with a port suffix
        let header = "[2001:db8::1]:8080";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN only the address is kept
        assert_eq!(ip, Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_strips_zone_from_bracketed_ipv6() {
        // GIVEN a bracketed link-local address with a zone and a port
        let header = "[fe80::1%eth0]:8080";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN both the zone and the port are dropped
        assert_eq!(ip, Some("fe80::1".parse().unwrap()));
    }

    #[test]
    fn first_forwarded_returns_none_for_garbage() {
        // GIVEN headers with no parseable address anywhere
        for header in ["", "   ", "unknown", "unknown, unknown", "not-an-ip", "::x"] {
            // WHEN the leftmost usable address is parsed
            // THEN there is none
            assert_eq!(first_forwarded(header), None, "header: {header:?}");
        }
    }

    #[test]
    fn source_ip_reports_the_address_family() {
        // GIVEN a v4 and a v6 address
        let v4 = SourceIp::new("203.0.113.7".parse().unwrap(), Source::Socket);
        let v6 = SourceIp::new("2001:db8::1".parse().unwrap(), Source::XForwardedFor);

        // WHEN they are constructed
        // THEN the family is reported as 4 and 6
        assert_eq!(v4.version, 4);
        assert_eq!(v6.version, 6);
    }

    #[test]
    fn first_forwarded_keeps_ipv4_mapped_ipv6_as_v6() {
        // GIVEN an IPv4-mapped IPv6 address, as an IPv6-terminated proxy emits
        let header = "::ffff:203.0.113.7";

        // WHEN the leftmost usable address is parsed
        let ip = first_forwarded(header);

        // THEN it stays the canonical IPv6 form rather than being collapsed
        assert_eq!(ip, Some("::ffff:203.0.113.7".parse().unwrap()));
        assert_eq!(SourceIp::new(ip.unwrap(), Source::XForwardedFor).version, 6);
    }

    #[test]
    fn normalize_base_makes_every_input_a_usable_nest_prefix() {
        // GIVEN bases written every way an operator might write them
        // THEN each becomes a leading-slash, trailing-slash-free path,
        // which is what `Router::nest` requires
        assert_eq!(normalize_base(""), "/");
        assert_eq!(normalize_base("/"), "/");
        assert_eq!(normalize_base("my-ip"), "/my-ip");
        assert_eq!(normalize_base("/my-ip"), "/my-ip");
        assert_eq!(normalize_base("/my-ip//"), "/my-ip");
        assert_eq!(normalize_base("  /my-ip/  "), "/my-ip");
    }
}
