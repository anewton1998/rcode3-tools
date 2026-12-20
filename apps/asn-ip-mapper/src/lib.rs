//! ASN-IP Mapper app: given an IP address, CIDR block, or ASN, return every
//! IP network and every ASN allocation held by the owning organization
//! (`registry` + `reg_id`).
//!
//! Like the psl-explorer, resolution runs server-side against the NRO
//! delegation tables (`nro_ip_networks` / `nro_asn_allocations`) through
//! [`db::nro`]. The page posts the query over HTMX and swaps an HTML result
//! fragment into the Results panel; the Summary history panel stays
//! client-side (Alpine + localStorage), same as the other explorers.
//!
//! The flow is: classify the input → find the delegation row(s) that *contain*
//! it → take the distinct orgs off those rows → fan out to each org's full
//! holdings. Every returned network and ASN carries a `( RDAP )` link that
//! auto-runs the matching query in the RDAP Explorer.
//!
//! See `apps/asn-ip-mapper/README.md` for the full design notes.

use std::net::IpAddr;

use askama::Template;
use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Html,
    routing::{get, post},
};
use chrono::NaiveDate;
use ipnet::IpNet;
use tower_http::services::ServeDir;
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::Level;
use ui_components::{ProgressBar, TextInput, Theme, ThemeAppSelect};

use db::Db;
use db::nro::{self, AsnAllocationRow, IpNetworkRow};
use db::results::Registry;

/// Cap on the distinct organizations one query may resolve to. A resource
/// normally maps to exactly one; a broad CIDR could straddle several, and past
/// this cap the answer is "query something more specific" rather than a
/// wall of tables.
const MAX_ORGS: usize = 8;

/// Cap on rows shown per category (networks / ASNs) per organization. Big
/// LIRs and cloud providers hold thousands of blocks; the cap keeps the
/// fragment renderable, with a truncation note when it bites.
const MAX_ROWS: usize = 1000;

/// Shared request state: the mount base, the optional database handle, the
/// RDAP Explorer's mount base used to build the inline RDAP links, and the
/// my-ip API URL used by the "your address" help link.
///
/// The handle is `None` when the gateway started without a usable
/// `DATABASE_URL`. The router is still mounted in that case so the app-switcher
/// link resolves to a clear "not configured" page rather than a bare 404.
#[derive(Clone)]
struct AppState {
    base: String,

    db: Option<Db>,

    rdap_base: String,

    my_ip_api: String,

    geofeeds_base: String,
}

#[derive(Template)]
#[template(path = "explorer.html")]
struct Explorer {
    search_input_html: String,
    progress_bar_html: String,
    theme_app_html: String,
    theme: &'static str,
    base: String,
    home_url: String,
    /// Fully-resolved my-ip endpoint the page fetches to show the visitor's
    /// own address in the How-to-use panel.
    my_ip_api: String,
}

#[derive(Template)]
#[template(path = "not_configured.html")]
struct NotConfigured {
    theme: &'static str,
    base: String,
    home_url: String,
    theme_app_html: String,
}

#[derive(Template)]
#[template(path = "result_found.html")]
struct ResultFound {
    queried: String,
    kind_label: &'static str,
    orgs: Vec<OrgBlock>,
    /// Per-org `registry: N IP networks, M ASNs` summary for the Summary
    /// history subtitle. Deliberately omits the reg-id.
    summary_attr: String,
    max_rows: usize,
}

#[derive(Template)]
#[template(path = "result_error.html")]
struct ResultError {
    message: String,
}

#[derive(Template)]
#[template(path = "status.html")]
struct StatusMessage {
    text: String,
}

/// One resolved organization with its full (capped) holdings.
struct OrgBlock {
    /// The RIR, lowercased for display (`arin`, `ripencc`, …).
    registry: String,
    /// The holder's in-series id.
    reg_id: String,
    /// Country code from the seed row, if any.
    cc: Option<String>,
    networks: Vec<NetworkRow>,
    asns: Vec<AsnRow>,
    networks_truncated: bool,
    asns_truncated: bool,
}

/// A network row in the result tables (display-ready strings).
struct NetworkRow {
    cidr: String,

    status: String,

    cc: String,

    date: String,

    rdap_href: String,

    geo_href: String,
}

/// An ASN allocation row in the result tables (display-ready strings).
struct AsnRow {
    /// `AS64496` for a single number, `AS64496 – AS64500` for a range.
    display: String,
    status: String,
    cc: String,
    date: String,
    rdap_href: String,
}

/// The two resource shapes the mapper accepts.
enum Resource {
    /// An IP address or CIDR block (a bare address is a /32 or /128 host).
    Net(IpNet),
    /// An autonomous system number.
    Asn(u32),
}

impl Resource {
    /// The display label for the query type.
    fn kind_label(&self) -> &'static str {
        match self {
            Resource::Net(net) => match net.network() {
                IpAddr::V4(_) if net.prefix_len() == 32 => "IPv4 address",
                IpAddr::V4(_) => "IPv4 CIDR",
                IpAddr::V6(_) if net.prefix_len() == 128 => "IPv6 address",
                IpAddr::V6(_) => "IPv6 CIDR",
            },
            Resource::Asn(_) => "ASN",
        }
    }
}

/// Outcome of classifying a raw query string.
fn classify(raw: &str) -> Result<Resource, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter an IP address, CIDR block, or ASN.".to_string());
    }
    if trimmed.contains('/') {
        return trimmed
            .parse::<IpNet>()
            // Canonicalize host bits (192.0.2.5/24 → 192.0.2.0/24) so the
            // displayed value and history dedup match the network actually
            // queried.
            .map(|net| Resource::Net(net.trunc()))
            .map_err(|_| format!("\"{trimmed}\" is not a valid CIDR block."));
    }
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return Ok(Resource::Net(IpNet::from(addr)));
    }
    // Optional "AS" prefix (case-insensitive) before a plain number.
    let core = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed)
        .trim();
    match core.parse::<u32>() {
        Ok(asn) => Ok(Resource::Asn(asn)),
        Err(_) => Err(format!(
            "\"{trimmed}\" is not an IP address, CIDR block, or ASN."
        )),
    }
}

/// An organization resolved from a seed delegation row.
struct SeedOrg {
    registry: Registry,
    reg_id: String,
    /// Country code carried by the seed row that first resolved this org.
    cc: Option<String>,
}

/// Distinct orgs from seed rows `(registry, reg_id, cc)`, order-preserving.
/// Rows without a `reg_id` cannot resolve an org and are skipped.
fn distinct_orgs(seeds: Vec<(Registry, Option<String>, Option<String>)>) -> Vec<SeedOrg> {
    let mut orgs: Vec<SeedOrg> = Vec::new();
    for (registry, reg_id, cc) in seeds {
        if let Some(reg_id) = reg_id
            && !orgs
                .iter()
                .any(|o| o.registry == registry && o.reg_id == reg_id)
        {
            orgs.push(SeedOrg {
                registry,
                reg_id,
                cc,
            });
        }
    }
    orgs
}

/// Build a same-tab RDAP Explorer link that runs `qtype` on `value`.
///
/// The RDAP Explorer auto-runs a lookup when opened with a `?query=` param, so
/// a plain anchor is enough to trigger it. `value` is percent-encoded even
/// though the values are already URL-safe, as a defensive measure.
fn rdap_href(rdap_base: &str, value: &str, qtype: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("query", value)
        .append_pair("type", qtype)
        .finish();
    format!("{rdap_base}?{query}")
}

/// Build a same-tab Geofeeds app link that queries `cidr`.
///
/// The Geofeeds app auto-runs a lookup when opened with a `?query=` param,
/// so a plain anchor is enough to trigger it. `cidr` is percent-encoded
/// even though the value is already URL-safe, as a defensive measure.
fn geo_href(geofeeds_base: &str, cidr: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("query", cidr)
        .finish();
    format!("{geofeeds_base}?{query}")
}

/// The RDAP query type code for a network row's address family.
fn net_qtype(network: &IpNet) -> &'static str {
    if network.network().is_ipv4() {
        "ip_v4_cidr"
    } else {
        "ip_v6_cidr"
    }
}

/// Display string for a missing optional field.
fn or_dash(value: Option<&str>) -> String {
    value.map_or_else(|| "—".to_string(), str::to_string)
}

/// Display string for an allocation date.
fn fmt_date(date: Option<NaiveDate>) -> String {
    date.map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "—".to_string())
}

/// ASN allocation display: a single number or an inclusive range.
fn asn_display(start: i64, end: i64) -> String {
    if start == end {
        format!("AS{start}")
    } else {
        format!("AS{start} – AS{end}")
    }
}

/// `N <noun>` with naive English pluralization (only the noun takes the `s`).
fn counted(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("{n} {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// The Summary-panel subtitle for the resolved orgs: each org's registry
/// with its displayed network and ASN counts, joined by ` · `. The reg-id
/// is intentionally left out; the counts are the (capped) ones shown in
/// the result tables, so the summary matches what the user sees.
fn summary_attr(blocks: &[OrgBlock]) -> String {
    blocks
        .iter()
        .map(|b| {
            format!(
                "{}: {}, {}",
                b.registry,
                counted(b.networks.len(), "IP network"),
                counted(b.asns.len(), "ASN")
            )
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn network_row(rdap_base: &str, geofeeds_base: &str, row: &IpNetworkRow) -> NetworkRow {
    let cidr = row.network.to_string();
    NetworkRow {
        rdap_href: rdap_href(rdap_base, &cidr, net_qtype(&row.network)),
        geo_href: geo_href(geofeeds_base, &cidr),
        cidr,
        status: row.status.clone(),
        cc: or_dash(row.cc.as_deref()),
        date: fmt_date(row.record_date),
    }
}

fn asn_row(rdap_base: &str, row: &AsnAllocationRow) -> AsnRow {
    AsnRow {
        display: asn_display(row.asn_start, row.asn_end),
        // The range start is the canonical handle for an RDAP autnum query.
        rdap_href: rdap_href(rdap_base, &row.asn_start.to_string(), "as_number"),
        status: row.status.clone(),
        cc: or_dash(row.cc.as_deref()),
        date: fmt_date(row.record_date),
    }
}

fn render_error(_: askama::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

fn render_error_fragment(message: String) -> Result<Html<String>, StatusCode> {
    let fragment = ResultError { message };
    Ok(Html(fragment.render().map_err(render_error)?))
}

async fn render_explorer(
    State(state): State<AppState>,
) -> Result<(HeaderMap, Html<String>), StatusCode> {
    let home_url = std::env::var("HOME_URL").unwrap_or_else(|_| "/".to_string());
    let theme = Theme::from_env().class_name();
    let theme_app_html = ThemeAppSelect::new().render().map_err(render_error)?;

    // Without a database there is nothing to resolve against; render a clear
    // "not configured" page so the app-switcher link never lands on a 404.
    if state.db.is_none() {
        let page = NotConfigured {
            theme,
            base: state.base,
            home_url,
            theme_app_html,
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok((headers, Html(page.render().map_err(render_error)?)));
    }

    let search_input = TextInput::new("query")
        .placeholder("8.8.8.8, 192.0.2.0/24, or AS65551")
        .x_model("query")
        .enter_activates("#map-btn");

    let page = Explorer {
        search_input_html: search_input.render().map_err(render_error)?,
        progress_bar_html: ProgressBar.render().map_err(render_error)?,
        theme_app_html,
        theme,
        base: state.base,
        home_url,
        my_ip_api: state.my_ip_api,
    };
    // The page embeds the inline app JS, so it must never be cached — a stale
    // copy would ship old logic.
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Html(page.render().map_err(render_error)?)))
}

#[derive(serde::Deserialize)]
struct MapParams {
    #[serde(default)]
    query: String,
}

/// HTMX fragment endpoint: resolve `?query=` and render the result fragment.
///
/// User-level outcomes (invalid input, no delegation, too many orgs) render as
/// an error fragment with status 200 so the browser always swaps something in;
/// only a database failure returns 5xx.
async fn map(
    State(state): State<AppState>,
    params: Result<Query<MapParams>, axum::extract::rejection::QueryRejection>,
) -> Result<Html<String>, StatusCode> {
    // A malformed query string (bad percent-encoding, non-UTF-8 bytes) would
    // otherwise be a bare 400 text rejection with no fragment. Render the
    // error fragment instead, per the always-swap-something contract.
    let raw = match params {
        Ok(Query(p)) => p.query,
        Err(_) => {
            tracing::debug!("map: malformed query string rejected");
            return render_error_fragment("Invalid request parameters.".to_string());
        }
    };

    let trimmed = raw.trim();
    let resource = match classify(trimmed) {
        Ok(resource) => resource,
        Err(message) => return render_error_fragment(message),
    };

    // No database handle means the mapper was never configured; report it as a
    // swap-able error fragment rather than failing.
    let Some(db) = state.db.as_ref() else {
        return render_error_fragment(
            "ASN-IP Mapper is not configured: the server has no DATABASE_URL. \
             Set it and restart to enable lookups."
                .to_string(),
        );
    };

    // Seed rows: the delegation(s) that hold the queried resource.
    let seeds: Vec<(Registry, Option<String>, Option<String>)> = match resource {
        Resource::Net(net) => nro::networks_containing(db, net)
            .await
            .map_err(|e| {
                tracing::error!(%e, query = %trimmed, "networks_containing failed");
                StatusCode::INTERNAL_SERVER_ERROR
            })?
            .into_iter()
            .map(|row| (row.registry, row.reg_id, row.cc))
            .collect(),
        Resource::Asn(asn) => nro::asns_containing(db, asn as i64)
            .await
            .map_err(|e| {
                tracing::error!(%e, query = %trimmed, "asns_containing failed");
                StatusCode::INTERNAL_SERVER_ERROR
            })?
            .into_iter()
            .map(|row| (row.registry, row.reg_id, row.cc))
            .collect(),
    };

    if seeds.is_empty() {
        return render_error_fragment(format!(
            "No NRO delegation covers \"{trimmed}\" (the resource is outside the \
             stored delegation set)."
        ));
    }

    let orgs = distinct_orgs(seeds);
    if orgs.is_empty() {
        return render_error_fragment(format!(
            "The delegation(s) covering \"{trimmed}\" carry no reg-id, so no \
             organization can be resolved."
        ));
    }
    if orgs.len() > MAX_ORGS {
        return render_error_fragment(format!(
            "\"{trimmed}\" resolves to {} organizations (max {MAX_ORGS}). \
             Query a more specific resource.",
            orgs.len()
        ));
    }

    // Fan out: each org's full holdings, capped per category.
    let mut blocks = Vec::with_capacity(orgs.len());
    for org in &orgs {
        let mut networks = nro::networks_for_org(db, org.registry, &org.reg_id)
            .await
            .map_err(|e| {
                tracing::error!(%e, reg_id = %org.reg_id, "networks_for_org failed");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
        let mut asns = nro::asns_for_org(db, org.registry, &org.reg_id)
            .await
            .map_err(|e| {
                tracing::error!(%e, reg_id = %org.reg_id, "asns_for_org failed");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
        let networks_truncated = networks.len() > MAX_ROWS;
        networks.truncate(MAX_ROWS);
        let asns_truncated = asns.len() > MAX_ROWS;
        asns.truncate(MAX_ROWS);
        blocks.push(OrgBlock {
            registry: org.registry.to_string(),
            reg_id: org.reg_id.clone(),
            cc: org.cc.clone(),
            networks: networks
                .iter()
                .map(|row| network_row(&state.rdap_base, &state.geofeeds_base, row))
                .collect(),
            asns: asns
                .iter()
                .map(|row| asn_row(&state.rdap_base, row))
                .collect(),
            networks_truncated,
            asns_truncated,
        });
    }

    let summary_attr = summary_attr(&blocks);

    let fragment = ResultFound {
        queried: trimmed.to_string(),
        kind_label: resource.kind_label(),
        summary_attr,
        max_rows: MAX_ROWS,
        orgs: blocks,
    };
    Ok(Html(fragment.render().map_err(render_error)?))
}

async fn save_settings() -> Result<Html<String>, StatusCode> {
    let fragment = StatusMessage {
        text: "Settings saved".to_string(),
    };
    Ok(Html(fragment.render().map_err(render_error)?))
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

/// Builds the ASN-IP Mapper router mounted at `base`.
///
/// `db` is the database handle to resolve against. Pass `None` when no
/// database is configured: the router still mounts (so the app-switcher link
/// resolves) but renders a "not configured" page and error fragments instead
/// of performing lookups.
///
/// `rdap_base` is the RDAP Explorer's mount base (e.g. `/rdap-explorer`),
/// used to build the inline "( RDAP )" links on every network and ASN. It is
/// normalized the same way as `base`.
///
/// `my_ip_base` is the my-ip app's mount base (e.g. `/my-ip`), used for the
/// How-to-use panel's "your address" link. Normalized the same way; when the
/// my-ip app is not mounted the link simply never appears.
///
/// `geofeeds_base` is the Geofeeds app's mount base (e.g. `/geofeeds`),
/// used to build the inline `GEO` link on every network row. Normalized
/// the same way as `base`.
pub fn router(
    base: &str,
    db: Option<Db>,
    rdap_base: &str,
    my_ip_base: &str,
    geofeeds_base: &str,
) -> Router {
    let base = normalize_base(base);
    let rdap_base = normalize_base(rdap_base);
    let my_ip_base = normalize_base(my_ip_base);
    let geofeeds_base = normalize_base(geofeeds_base);
    let url_base = if base == "/" {
        String::new()
    } else {
        base.clone()
    };
    let my_ip_api = if my_ip_base == "/" {
        my_ip::API_PATH.to_string()
    } else {
        format!("{my_ip_base}{}", my_ip::API_PATH)
    };

    let state = AppState {
        base: url_base,
        db,
        rdap_base,
        my_ip_api,
        geofeeds_base,
    };

    let app = Router::new()
        .route("/", get(render_explorer))
        .route("/api/map", get(map))
        .route("/api/settings", post(save_settings))
        .route(
            "/base.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    ui_components::global_css(),
                )
            }),
        )
        .nest_service(
            "/static",
            ServeDir::new(format!("{}/static", env!("CARGO_MANIFEST_DIR"))),
        )
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(DefaultMakeSpan::new().level(Level::INFO))
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
        .with_state(state);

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
    fn classify_accepts_a_bare_ipv4() {
        // GIVEN a bare IPv4 address
        // WHEN classified
        let resource = classify(" 8.8.8.8 ").unwrap();
        // THEN it is a /32 host network
        match &resource {
            Resource::Net(net) => {
                assert_eq!(net.to_string(), "8.8.8.8/32");
                assert_eq!(resource.kind_label(), "IPv4 address");
            }
            Resource::Asn(_) => panic!("expected a network"),
        }
    }

    #[test]
    fn classify_accepts_a_bare_ipv6() {
        match classify("2001:db8::1") {
            Ok(resource @ Resource::Net(_)) => {
                if let Resource::Net(net) = &resource {
                    assert_eq!(net.prefix_len(), 128);
                }
                assert_eq!(resource.kind_label(), "IPv6 address");
            }
            Ok(Resource::Asn(_)) => panic!("expected a network"),
            Err(e) => panic!("expected ok, got {e}"),
        }
    }

    #[test]
    fn classify_accepts_cidrs() {
        match classify("192.0.2.0/24") {
            Ok(resource @ Resource::Net(_)) => {
                if let Resource::Net(net) = &resource {
                    assert_eq!(net.prefix_len(), 24);
                }
                assert_eq!(resource.kind_label(), "IPv4 CIDR");
            }
            Ok(Resource::Asn(_)) => panic!("expected a network"),
            Err(e) => panic!("expected ok, got {e}"),
        }
        match classify("2001:db8::/32") {
            Ok(resource @ Resource::Net(_)) => {
                if let Resource::Net(net) = &resource {
                    assert_eq!(net.prefix_len(), 32);
                }
                assert_eq!(resource.kind_label(), "IPv6 CIDR");
            }
            Ok(Resource::Asn(_)) => panic!("expected a network"),
            Err(e) => panic!("expected ok, got {e}"),
        }
    }

    #[test]
    fn classify_canonicalizes_host_bits() {
        // GIVEN a CIDR with host bits set
        // WHEN classified
        match classify("192.0.2.5/24") {
            // THEN ipnet normalizes it to the network address
            Ok(Resource::Net(net)) => assert_eq!(net.to_string(), "192.0.2.0/24"),
            Ok(Resource::Asn(_)) => panic!("expected a network"),
            Err(e) => panic!("expected ok, got {e}"),
        }
    }

    #[test]
    fn classify_accepts_plain_and_prefixed_asns() {
        match classify("65551") {
            Ok(Resource::Asn(asn)) => assert_eq!(asn, 65551),
            Ok(Resource::Net(_)) => panic!("expected an ASN"),
            Err(e) => panic!("expected ok, got {e}"),
        }
        match classify("AS65551") {
            Ok(Resource::Asn(asn)) => assert_eq!(asn, 65551),
            Ok(Resource::Net(_)) => panic!("expected an ASN"),
            Err(e) => panic!("expected ok, got {e}"),
        }
        match classify("as15169") {
            Ok(Resource::Asn(asn)) => assert_eq!(asn, 15169),
            Ok(Resource::Net(_)) => panic!("expected an ASN"),
            Err(e) => panic!("expected ok, got {e}"),
        }
    }

    #[test]
    fn classify_rejects_out_of_range_asns() {
        // GIVEN a number beyond the 32-bit ASN space
        // THEN it is rejected, not silently wrapped
        assert!(classify("4294967296").is_err());
        assert!(classify("-1").is_err());
    }

    #[test]
    fn classify_rejects_garbage_and_empty() {
        assert!(classify("").is_err());
        assert!(classify("   ").is_err());
        assert!(classify("not a resource").is_err());
        assert!(classify("192.0.2.0/33").is_err());
        // An "AS" prefix with nothing after it is not an ASN.
        assert!(classify("AS").is_err());
    }

    #[test]
    fn distinct_orgs_dedups_and_skips_missing_reg_ids() {
        // GIVEN seed rows with duplicates and reg-id-less rows
        let seeds = vec![
            (
                Registry::Arin,
                Some("ORANGE".to_string()),
                Some("us".to_string()),
            ),
            (Registry::Arin, None, None),
            (
                Registry::Arin,
                Some("ORANGE".to_string()),
                Some("de".to_string()),
            ),
            (Registry::Ripencc, Some("ORANGE".to_string()), None),
        ];
        // WHEN deduped
        let orgs = distinct_orgs(seeds);
        // THEN only the distinct reg-id-bearing orgs remain, in first-seen
        // order, carrying the first-seen cc
        assert_eq!(orgs.len(), 2);
        assert_eq!(orgs[0].registry, Registry::Arin);
        assert_eq!(orgs[0].reg_id, "ORANGE");
        assert_eq!(orgs[0].cc.as_deref(), Some("us"));
        assert_eq!(orgs[1].registry, Registry::Ripencc);
        assert_eq!(orgs[1].reg_id, "ORANGE");
        assert_eq!(orgs[1].cc, None);
    }

    #[test]
    fn rdap_href_builds_cidr_and_asn_links() {
        // GIVEN a base
        // WHEN links are built for each resource kind
        let v4 = rdap_href("/rdap-explorer", "192.0.2.0/24", "ip_v4_cidr");
        let v6 = rdap_href("/rdap-explorer", "2001:db8::/32", "ip_v6_cidr");
        let asn = rdap_href("/rdap-explorer", "64496", "as_number");
        // THEN each carries the query and its type code
        assert_eq!(v4, "/rdap-explorer?query=192.0.2.0%2F24&type=ip_v4_cidr");
        assert_eq!(
            v6,
            "/rdap-explorer?query=2001%3Adb8%3A%3A%2F32&type=ip_v6_cidr"
        );
        assert_eq!(asn, "/rdap-explorer?query=64496&type=as_number");
    }

    #[test]
    fn geo_href_builds_cidr_links() {
        // GIVEN a base
        // WHEN links are built for each address family
        let v4 = geo_href("/geofeeds", "192.0.2.0/24");
        let v6 = geo_href("/geofeeds", "2001:db8::/32");
        // THEN each carries the percent-encoded CIDR as the query
        assert_eq!(v4, "/geofeeds?query=192.0.2.0%2F24");
        assert_eq!(v6, "/geofeeds?query=2001%3Adb8%3A%3A%2F32");
    }

    #[test]
    fn net_qtype_follows_address_family() {
        let v4: IpNet = "192.0.2.0/24".parse().unwrap();
        let v6: IpNet = "2001:db8::/32".parse().unwrap();
        assert_eq!(net_qtype(&v4), "ip_v4_cidr");
        assert_eq!(net_qtype(&v6), "ip_v6_cidr");
    }

    #[test]
    fn asn_display_covers_single_and_range() {
        assert_eq!(asn_display(65551, 65551), "AS65551");
        assert_eq!(asn_display(64496, 64500), "AS64496 – AS64500");
    }

    fn org_block(registry: &str, nets: usize, asns: usize) -> OrgBlock {
        let net = || NetworkRow {
            cidr: "192.0.2.0/24".into(),
            status: "assigned".into(),
            cc: "us".into(),
            date: "—".into(),
            rdap_href: "#".into(),
            geo_href: "#".into(),
        };
        let asn = || AsnRow {
            display: "AS64496".into(),
            status: "assigned".into(),
            cc: "us".into(),
            date: "—".into(),
            rdap_href: "#".into(),
        };
        OrgBlock {
            registry: registry.to_string(),
            reg_id: format!("{registry}-REGID"),
            cc: None,
            networks: (0..nets).map(|_| net()).collect(),
            asns: (0..asns).map(|_| asn()).collect(),
            networks_truncated: false,
            asns_truncated: false,
        }
    }

    #[test]
    fn counted_pluralizes_only_the_noun() {
        assert_eq!(counted(1, "IP network"), "1 IP network");
        assert_eq!(counted(2, "IP network"), "2 IP networks");
        assert_eq!(counted(0, "ASN"), "0 ASNs");
        assert_eq!(counted(3, "ASN"), "3 ASNs");
    }

    #[test]
    fn summary_attr_lists_registry_and_counts_without_reg_id() {
        // GIVEN two resolved orgs with different holdings
        let blocks = vec![org_block("arin", 2, 1), org_block("ripencc", 0, 0)];

        // WHEN summarized
        let s = summary_attr(&blocks);

        // THEN each org shows registry + counts joined by ` · `, and the
        // reg-id never appears
        assert_eq!(
            s,
            "arin: 2 IP networks, 1 ASN · ripencc: 0 IP networks, 0 ASNs"
        );
        assert!(!s.contains("REGID"), "reg-id must not leak: {s}");
    }

    #[test]
    fn summary_attr_single_org_uses_singular_and_no_separator() {
        let blocks = vec![org_block("arin", 1, 1)];
        assert_eq!(summary_attr(&blocks), "arin: 1 IP network, 1 ASN");
    }

    #[test]
    fn summary_attr_empty_is_empty() {
        assert_eq!(summary_attr(&[]), "");
    }

    #[test]
    fn or_dash_and_fmt_date_fill_missing_values() {
        assert_eq!(or_dash(Some("us")), "us");
        assert_eq!(or_dash(None), "—");
        assert_eq!(fmt_date(None), "—");
        assert_eq!(
            fmt_date(Some(NaiveDate::from_ymd_opt(2026, 1, 2).unwrap())),
            "2026-01-02"
        );
    }
}
