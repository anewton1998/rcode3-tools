//! Geofeeds app: given an IP address or CIDR block, list every geofeed entry
//! that **contains** it and was **contained** (not overclaiming) within its
//! advertising RDAP network — feed lines marked `claim = 'contained'` whose
//! `prefix` covers the entered address or block.
//!
//! Like the psl-explorer and asn-ip-mapper, resolution runs server-side
//! against Postgres through the `db` crate. The page posts the query over
//! HTMX and swaps an HTML result fragment into the Results panel; the
//! Summary history panel stays client-side (Alpine + localStorage), same as
//! the other explorers.
//!
//! Country and region codes are enriched with `rust_iso3166` **on the
//! server**: the crate's data never leaves the backend, and the browser only
//! receives the rendered display strings.
//!
//! When the query finds no entries, the app falls back to the diagnostic
//! stores — `geofeed_errors`, `rdap_errors`, and `rdap_results` — and
//! renders whatever problem information exists for the entered range.
//! When nothing exists there either, the error fragment offers an RDAP
//! Explorer handoff: "Query RDAP to find the geofeed."
//!
//! See `apps/geofeeds/README.md` for the full design notes.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use askama::Template;
use axum::{
    Router,
    extract::{Path as PathParam, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, NaiveDate, Utc};
use ipnet::IpNet;
use tower_http::services::ServeDir;
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::Level;
use ui_components::{ProgressBar, TextInput, Theme, ThemeAppSelect};

use db::Db;
use db::geofeed::{self, ContainedDetailRow};
use db::geofeed_errors;
use db::rdap_errors;
use db::results;

/// Cap on the rows shown per table (entries, and each fallback category).
/// A broad CIDR can match a lot; the cap keeps the fragment renderable,
/// with a truncation note when it bites.
const MAX_ROWS: i64 = 200;

/// Shared request state: the mount base, the optional database handle, the
/// RDAP Explorer's mount base used to build the inline RDAP links, the
/// my-ip API URL used by the "your address" help link, and the optional
/// export directory holding the daily `geofeed-YYYY-MM-DD.csv`
/// files written by the `geofeed-export` task.
///
/// The handle is `None` when the gateway started without a usable
/// `DATABASE_URL`. The router is still mounted in that case so the
/// app-switcher link resolves to a clear "not configured" page rather than a
/// bare 404.
#[derive(Clone)]
struct AppState {
    base: String,
    db: Option<Db>,
    rdap_base: String,
    my_ip_api: String,
    export_dir: Option<PathBuf>,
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
    /// The newest published export, for the How-to-use download link.
    /// `None` (link hidden) when nothing is published.
    latest_export: Option<LatestExport>,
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
    entries: Vec<EntryRow>,
    truncated: bool,
    summary_attr: String,
    max_rows: i64,
}

#[derive(Template)]
#[template(path = "result_errors.html")]
struct ResultErrors {
    queried: String,
    kind_label: &'static str,
    feed_errors: Vec<FeedErrorRow>,
    rdap_errors: Vec<RdapErrorRow>,
    rdap_results: Vec<RdapResultRow>,
    feed_truncated: bool,
    rdap_error_truncated: bool,
    rdap_result_truncated: bool,
    summary_attr: String,
    /// Whether the result carries a geofeed or RDAP error — drives the warn
    /// highlight on the Summary-panel subtitle.
    warn: bool,
    max_rows: i64,
}

#[derive(Template)]
#[template(path = "result_error.html")]
struct ResultError {
    message: String,

    /// RDAP Explorer handoff for a "found nothing" result: the link that lets
    /// the visitor query RDAP directly for the entered resource. `None`
    /// (link hidden) for every other failure, where querying RDAP would not
    /// be the way forward.
    rdap_href: Option<String>,
}

#[derive(Template)]
#[template(path = "status.html")]
struct StatusMessage {
    text: String,
}

/// A geofeed entry prepared for display (all fields resolved to strings).
struct EntryRow {
    /// The line's network.
    prefix: String,

    /// Country as "Name (CC)", or the raw code, or an em dash.
    country: CopyField,

    /// Region as "Name (CODE)", or the raw code, or an em dash.
    region: CopyField,

    /// City, or an em dash.
    city: CopyField,

    /// Postal code, or an em dash.
    postal_code: CopyField,

    /// Source line number within the feed.
    line_number: i64,

    /// Whether the line needed a recoverable repair to pass validation.
    repaired: bool,

    /// When the row was written.
    created_at: String,

    /// The RDAP result address this entry maps back to.
    rdap_result_address: String,

    /// The RIR of that RDAP result.
    registry: String,

    /// RDAP Explorer link for the result address.
    rdap_href: String,

    /// The geofeed URL that advertised this line, if any.
    geofeed_href: Option<String>,
}

/// A `geofeed_errors` row prepared for display.
struct FeedErrorRow {
    /// `fetch` or `parse`.
    kind: String,
    /// `warning` or `error`.
    severity: String,
    /// Stable snake_case sub-classification.
    code: String,
    /// The geofeed URL the problem is about.
    href: String,
    /// Per-line context (`line N · field = value`), or an em dash.
    context: String,
    /// Human-readable message.
    detail: String,
    /// When the row was written.
    created_at: String,
}

/// An `rdap_errors` row prepared for display.
struct RdapErrorRow {
    /// `transport`, `status`, or `parse`.
    kind: String,
    /// `warning` or `error`.
    severity: String,
    /// Stable snake_case sub-classification.
    code: String,
    /// Human-readable message.
    detail: String,
    /// When the row was written.
    created_at: String,
}

/// An `rdap_results` row prepared for display (fallback context).
struct RdapResultRow {
    /// The queried address.
    address: String,
    /// The RIR that served it.
    registry: String,
    /// The advertised geofeed href, or "none advertised".
    geofeed: String,
    /// When the result was written.
    queried_at: String,
    /// RDAP Explorer link for the address.
    rdap_href: String,
}

/// Trim and parse the raw query into the network to search. A bare address
/// becomes a `/32` or `/128` host, and a CIDR's host bits are canonicalized
/// (`192.0.2.5/24` searches `192.0.2.0/24`).
///
/// Note the result fragment echoes the **raw** input in its "Queried" row,
/// as the sibling apps do — so the canonical network is what was searched,
/// not what is displayed or deduped against in the client's history.
fn classify(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter an IP address or CIDR block.".to_string());
    }
    if trimmed.contains('/') {
        return trimmed
            .parse::<IpNet>()
            .map(|net| net.trunc())
            .map_err(|_| format!("\"{trimmed}\" is not a valid CIDR block."));
    }
    trimmed
        .parse::<IpAddr>()
        .map(IpNet::from)
        .map_err(|_| format!("\"{trimmed}\" is not an IP address or CIDR block."))
}

/// The display label for the query type.
fn kind_label(net: &IpNet) -> &'static str {
    match net.network() {
        IpAddr::V4(_) if net.prefix_len() == 32 => "IPv4 address",
        IpAddr::V4(_) => "IPv4 CIDR",
        IpAddr::V6(_) if net.prefix_len() == 128 => "IPv6 address",
        IpAddr::V6(_) => "IPv6 CIDR",
    }
}

/// One run of a copyable cell: `prefix`, then `value`, then the button
/// that copies `value`.
struct CopyPart {
    /// Literal text before the value. `" ("` on a code run puts its
    /// button inside the parentheses, next to the code it copies.
    prefix: String,

    /// The value shown here, and copied by the trailing button.
    value: String,

    /// What the trailing button is called ("country name"), or `None`
    /// when this run has nothing to copy.
    button: Option<&'static str>,
}

/// A cell value with its copy buttons placed where they belong. An absent
/// field is a bare em dash with nothing to copy.
struct CopyField {
    /// The cell, in render order.
    parts: Vec<CopyPart>,
}

/// A literal run with nothing to copy.
fn plain(prefix: &str) -> CopyPart {
    CopyPart {
        prefix: prefix.to_string(),
        value: String::new(),
        button: None,
    }
}

/// A run whose value can be copied.
fn copyable(prefix: &str, value: &str, label: &'static str) -> CopyPart {
    CopyPart {
        prefix: prefix.to_string(),
        value: value.to_string(),
        button: Some(label),
    }
}

/// The absent-field cell: an em dash, no copy button.
fn dash_field() -> CopyField {
    CopyField {
        parts: vec![plain("—")],
    }
}

/// Country cell: `Name[copy] (CC[copy])` — the name's button trails the
/// name, the code's sits inside the parentheses with the code. An
/// unknown code shows and copies alone; `None` or empty is an em dash.
///
/// The lookup folds case even though the schema's `^[A-Z]{2}$` check
/// already guarantees uppercase.
fn country_field(alpha2code: Option<&str>) -> CopyField {
    let Some(code) = alpha2code.filter(|c| !c.is_empty()) else {
        return dash_field();
    };
    match rust_iso3166::from_alpha2(&code.to_ascii_uppercase()) {
        Some(country) => CopyField {
            parts: vec![
                copyable("", country.name, "country name"),
                copyable(" (", country.alpha2, "country code"),
                plain(")"),
            ],
        },
        None => CopyField {
            parts: vec![copyable("", code, "country code")],
        },
    }
}

/// Region cell: `Name[copy] (CODE[copy])`, placed the same way as the
/// country. An unknown region shows and copies the raw code alone; `None`
/// or empty is an em dash.
fn region_field(region: Option<&str>) -> CopyField {
    let Some(raw) = region.filter(|r| !r.is_empty()) else {
        return dash_field();
    };
    match subdivision_name(raw) {
        Some(name) => CopyField {
            parts: vec![
                copyable("", name, "region name"),
                copyable(" (", raw, "region code"),
                plain(")"),
            ],
        },
        None => CopyField {
            parts: vec![copyable("", raw, "region code")],
        },
    }
}

/// A plain value cell with a single copy button; `None` or empty is an
/// em dash with nothing to copy.
fn value_field(value: Option<&str>, label: &'static str) -> CopyField {
    match value {
        Some(v) if !v.is_empty() => CopyField {
            parts: vec![copyable("", v, label)],
        },
        _ => dash_field(),
    }
}

/// Look up the ISO 3166-2 subdivision name for a region code like `US-CA`.
fn subdivision_name(region: &str) -> Option<&'static str> {
    let upper = region.to_ascii_uppercase();
    let (alpha2, _) = upper.split_once('-')?;
    let country = rust_iso3166::from_alpha2(alpha2)?;
    country
        .subdivisions()?
        .iter()
        .find(|s| s.code == upper)
        .map(|s| s.name)
}

/// Display string for a stored timestamp.
fn fmt_datetime(ts: DateTime<Utc>) -> String {
    ts.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// Build a same-tab RDAP Explorer link that runs `qtype` on `value`.
fn rdap_href(rdap_base: &str, value: &str, qtype: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("query", value)
        .append_pair("type", qtype)
        .finish();
    format!("{rdap_base}?{query}")
}

/// The RDAP query type code for an address's family.
fn addr_qtype(addr: IpAddr) -> &'static str {
    if addr.is_ipv4() {
        "ip_v4_addr"
    } else {
        "ip_v6_addr"
    }
}

/// `N <noun>` with an explicit plural form, so irregular nouns ("entry" →
/// "entries") pluralize correctly.
fn counted(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

/// Turn a fetched page into `(rows, truncated)`: the cap is detected by
/// fetching one row more than the cap allows.
fn cap<T>(mut rows: Vec<T>, max: i64) -> (Vec<T>, bool) {
    let max = max as usize;
    let truncated = rows.len() > max;
    rows.truncate(max);
    (rows, truncated)
}

/// Map a contained entry row to its display form, enriching the country and
/// region codes with `rust_iso3166` names on the server.
fn entry_row(rdap_base: &str, row: &ContainedDetailRow) -> EntryRow {
    let rdap_result_address = row.rdap_result_address.to_string();
    EntryRow {
        prefix: row.prefix.to_string(),
        country: country_field(row.alpha2code.as_deref()),
        region: region_field(row.region.as_deref()),
        city: value_field(row.city.as_deref(), "city"),
        postal_code: value_field(row.postal_code.as_deref(), "postal code"),
        line_number: row.line_number,
        repaired: row.repaired,
        created_at: fmt_datetime(row.created_at),
        rdap_href: rdap_href(
            rdap_base,
            &rdap_result_address,
            addr_qtype(row.rdap_result_address),
        ),
        rdap_result_address,
        registry: row.registry.to_string(),
        geofeed_href: row.geofeed_href.clone(),
    }
}

/// Map a `geofeed_errors` row to its display form.
fn feed_error_row(row: &db::geofeed_errors::GeofeedErrorRow) -> FeedErrorRow {
    let context = match (row.line_number, row.field.as_deref(), row.value.as_deref()) {
        (Some(line), Some(field), Some(value)) => format!("line {line} · {field} = {value}"),
        (Some(line), Some(field), None) => format!("line {line} · {field}"),
        (Some(line), None, _) => format!("line {line}"),
        _ => "—".to_string(),
    };
    FeedErrorRow {
        kind: row.kind.to_string(),
        severity: row.severity.to_string(),
        code: row.code.clone(),
        href: row.href.clone(),
        context,
        detail: row.detail.clone(),
        created_at: fmt_datetime(row.created_at),
    }
}

/// Map an `rdap_errors` row to its display form.
fn rdap_error_row(row: &db::rdap_errors::RdapErrorRow) -> RdapErrorRow {
    RdapErrorRow {
        kind: row.kind.to_string(),
        severity: row.severity.to_string(),
        code: row.code.clone(),
        detail: row.detail.clone(),
        created_at: fmt_datetime(row.created_at),
    }
}

/// Map an `rdap_results` summary row to its display form.
fn rdap_result_row(rdap_base: &str, row: &results::ResultSummaryRow) -> RdapResultRow {
    let address = row.address.to_string();
    RdapResultRow {
        geofeed: row
            .geofeed_href
            .clone()
            .unwrap_or_else(|| "none advertised".to_string()),
        rdap_href: rdap_href(rdap_base, &address, addr_qtype(row.address)),
        address,
        registry: row.registry.to_string(),
        queried_at: fmt_datetime(row.queried_at),
    }
}

/// The Summary-panel subtitle for the entries result.
fn entries_summary(count: usize, truncated: bool) -> String {
    let base = counted(
        count,
        "contained geofeed entry",
        "contained geofeed entries",
    );
    if truncated {
        format!("{base} (truncated)")
    } else {
        base
    }
}

/// The Summary-panel subtitle for the fallback (no entries) result.
fn errors_summary(feed_errors: usize, rdap_error_count: usize, rdap_result_count: usize) -> String {
    let mut parts = Vec::new();
    if feed_errors > 0 {
        parts.push(counted(feed_errors, "geofeed error", "geofeed errors"));
    }
    if rdap_error_count > 0 {
        parts.push(counted(rdap_error_count, "RDAP error", "RDAP errors"));
    }
    if rdap_result_count > 0 {
        parts.push(counted(rdap_result_count, "RDAP result", "RDAP results"));
    }
    format!("no entries — {}", parts.join(", "))
}

fn render_error(_: askama::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

fn render_error_fragment(
    message: String,
    rdap_href: Option<String>,
) -> Result<Html<String>, StatusCode> {
    let fragment = ResultError { message, rdap_href };
    Ok(Html(fragment.render().map_err(render_error)?))
}

/// The RDAP Explorer handoff for a "found nothing" result: the entered
/// resource handed over exactly as typed, with the explorer's auto-detect
/// picking the query type, so a bare address and a CIDR alike arrive
/// unchanged.
fn rdap_handoff_href(rdap_base: &str, queried: &str) -> String {
    rdap_href(rdap_base, queried, "auto")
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
        .placeholder("8.8.8.8 or 192.0.2.0/24")
        .x_model("query")
        .enter_activates("#geofeeds-btn");

    // Resolve the download link before `state.base` moves into the page.
    let latest_export = match state.export_dir.as_deref() {
        Some(dir) => latest_export(dir, &state.base).await,
        None => None,
    };

    let page = Explorer {
        search_input_html: search_input.render().map_err(render_error)?,
        progress_bar_html: ProgressBar.render().map_err(render_error)?,
        theme_app_html,
        theme,
        base: state.base,
        home_url,
        my_ip_api: state.my_ip_api,
        latest_export,
    };
    // The page embeds the inline app JS, so it must never be cached — a stale
    // copy would ship old logic.
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Html(page.render().map_err(render_error)?)))
}

#[derive(serde::Deserialize)]
struct LookupParams {
    #[serde(default)]
    query: String,
}

/// HTMX fragment endpoint: resolve `?query=` and render the result fragment.
///
/// User-level outcomes (invalid input, nothing found anywhere) render as an
/// error fragment with status 200 so the browser always swaps something in;
/// only a database failure returns 5xx.
async fn lookup(
    State(state): State<AppState>,
    params: Result<Query<LookupParams>, axum::extract::rejection::QueryRejection>,
) -> Result<Html<String>, StatusCode> {
    // A malformed query string (bad percent-encoding, non-UTF-8 bytes) would
    // otherwise be a bare 400 text rejection with no fragment. Render the
    // error fragment instead, per the always-swap-something contract.
    let raw = match params {
        Ok(Query(p)) => p.query,
        Err(_) => {
            tracing::debug!("lookup: malformed query string rejected");
            return render_error_fragment("Invalid request parameters.".to_string(), None);
        }
    };

    let trimmed = raw.trim();
    let net = match classify(trimmed) {
        Ok(net) => net,
        // No parsable resource, so nothing to hand over to RDAP.
        Err(message) => return render_error_fragment(message, None),
    };

    // No database handle means the app was never configured; report it as a
    // swap-able error fragment rather than failing.
    let Some(db) = state.db.as_ref() else {
        return render_error_fragment(
            "Geofeeds is not configured: the server has no DATABASE_URL. \
             Set it and restart to enable lookups."
                .to_string(),
            None,
        );
    };

    let label = kind_label(&net);

    // Primary read: contained (not overclaiming) entries whose prefix covers
    // the entered address or block.
    let entries = geofeed::find_contained_covering(db, net, MAX_ROWS + 1)
        .await
        .map_err(|e| {
            tracing::error!(%e, query = %trimmed, "find_contained_covering failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let (entries, truncated) = cap(entries, MAX_ROWS);

    if !entries.is_empty() {
        let rows: Vec<EntryRow> = entries
            .iter()
            .map(|row| entry_row(&state.rdap_base, row))
            .collect();
        let summary_attr = entries_summary(rows.len(), truncated);
        let fragment = ResultFound {
            queried: trimmed.to_string(),
            kind_label: label,
            entries: rows,
            truncated,
            summary_attr,
            max_rows: MAX_ROWS,
        };
        return Ok(Html(fragment.render().map_err(render_error)?));
    }

    // Fallback: no entries — surface the diagnostic stores for the range.
    let feed_errors = geofeed_errors::find_overlapping(db, net, MAX_ROWS + 1)
        .await
        .map_err(|e| {
            tracing::error!(%e, query = %trimmed, "geofeed_errors::find_overlapping failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let rdap_errs = rdap_errors::find_overlapping(db, net, MAX_ROWS + 1)
        .await
        .map_err(|e| {
            tracing::error!(%e, query = %trimmed, "rdap_errors::find_overlapping failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let rdap_results = results::find_within(db, net, MAX_ROWS + 1)
        .await
        .map_err(|e| {
            tracing::error!(%e, query = %trimmed, "results::find_within failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if feed_errors.is_empty() && rdap_errs.is_empty() && rdap_results.is_empty() {
        // Nothing here says anything about the range — hand the visitor to
        // the RDAP Explorer to find the geofeed at its source instead.
        return render_error_fragment(
            format!("No contained geofeed entries or recorded problems for \"{trimmed}\"."),
            Some(rdap_handoff_href(&state.rdap_base, trimmed)),
        );
    }

    let (feed_errors, feed_truncated) = cap(feed_errors, MAX_ROWS);
    let (rdap_errs, rdap_error_truncated) = cap(rdap_errs, MAX_ROWS);
    let (rdap_results, rdap_result_truncated) = cap(rdap_results, MAX_ROWS);

    let summary_attr = errors_summary(feed_errors.len(), rdap_errs.len(), rdap_results.len());
    let fragment = ResultErrors {
        queried: trimmed.to_string(),
        kind_label: label,
        feed_errors: feed_errors.iter().map(feed_error_row).collect(),
        rdap_errors: rdap_errs.iter().map(rdap_error_row).collect(),
        rdap_results: rdap_results
            .iter()
            .map(|row| rdap_result_row(&state.rdap_base, row))
            .collect(),
        feed_truncated,
        rdap_error_truncated,
        rdap_result_truncated,
        summary_attr,
        warn: !feed_errors.is_empty() || !rdap_errs.is_empty(),
        max_rows: MAX_ROWS,
    };
    Ok(Html(fragment.render().map_err(render_error)?))
}

async fn save_settings() -> Result<Html<String>, StatusCode> {
    let fragment = StatusMessage {
        text: "Settings saved".to_string(),
    };
    Ok(Html(fragment.render().map_err(render_error)?))
}

/// Suffix of the manifest the `geofeed-export` task writes beside each
/// daily CSV. Duplicated from the task crate on purpose: this app must not
/// depend on a task binary's library, and the validator fails closed if the
/// two ever drift apart.
const SIDECAR_SUFFIX: &str = ".meta.json";

/// Upper bound on a manifest read. A real one is a couple of hundred bytes;
/// the cap stops a planted file with a valid name from being slurped into
/// memory on every page view before the JSON parse rejects it.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// Validate and parse the `YYYY-MM-DD` between `geofeed-` and a suffix:
/// fixed-width digits, dashes in place, and a real calendar date.
fn dated_stem(stem: &str) -> Option<NaiveDate> {
    let fixed_shape = stem.len() == 10
        && stem.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !fixed_shape {
        return None;
    }
    NaiveDate::parse_from_str(stem, "%Y-%m-%d").ok()
}

/// The calendar date a dated export filename names, or `None`. The single
/// parser behind both filename validation and "newest export" ordering, so
/// the two can never drift apart.
fn export_date(name: &str) -> Option<NaiveDate> {
    let stem = name.strip_prefix("geofeed-")?.strip_suffix(".csv")?;
    dated_stem(stem)
}

/// The calendar date a manifest filename names, or `None`. The daily CSV
/// never matches: the two suffixes do not overlap.
fn sidecar_date(name: &str) -> Option<NaiveDate> {
    let stem = name
        .strip_prefix("geofeed-")?
        .strip_suffix(SIDECAR_SUFFIX)?;
    dated_stem(stem)
}

/// Strict validation of a requested export filename: exactly
/// `geofeed-YYYY-MM-DD.csv` with fixed-width digits and a real calendar
/// date. Checked before the path is ever touched, so traversal sequences
/// and foreign names can never reach the filesystem.
fn is_export_filename(name: &str) -> bool {
    export_date(name).is_some()
}

/// The newest published export, as the How-to-use download link needs it.
struct LatestExport {
    /// Mount-relative URL of the dated file.
    href: String,

    /// The dated filename (`geofeed-2026-12-14.csv`).
    filename: String,

    /// Distinct contained prefixes in the file.
    rows: u64,
}

/// The part of the export manifest this app reads. Unknown fields are
/// ignored, so the export task can extend the format without breaking it.
#[derive(serde::Deserialize)]
struct Manifest {
    /// The CSV this manifest describes.
    file: String,

    /// The export day as `%Y-%m-%d`.
    day: String,

    /// Distinct contained prefixes in the file.
    rows: u64,
}

/// Resolve the newest published export for the download link.
///
/// The manifest is the publication record: a CSV without a valid one is
/// not published and gets no link. Candidates are tried newest-first, so
/// one unreadable manifest falls through to the previous day rather than
/// killing the link outright. Every gate runs before the href is built —
/// the manifest's `file` must be a valid export name, must name the same
/// day as the manifest itself, and must be a regular file, never a symlink
/// the serving path would refuse.
async fn latest_export(dir: &Path, base: &str) -> Option<LatestExport> {
    let mut candidates = Vec::new();
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        // An absent export dir is the ordinary unconfigured state, not
        // something worth warning about on every page view.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(dir = %dir.display(), "export directory not present");
            return None;
        }
        Err(err) => {
            tracing::warn!(%err, dir = %dir.display(), "listing export manifests failed");
            return None;
        }
    };
    loop {
        match entries.next_entry().await {
            Ok(Some(entry)) => {
                let name = entry.file_name().to_string_lossy().into_owned();
                if sidecar_date(&name).is_some() {
                    candidates.push(name);
                }
            }
            Ok(None) => break,
            // A mid-listing failure costs the rest of the directory, not
            // what is already in hand — the newest manifest is usually
            // among it, so keep going rather than dropping the link.
            Err(err) => {
                tracing::warn!(%err, dir = %dir.display(), "listing export manifests stopped early");
                break;
            }
        }
    }
    // Newest first: the ISO date in the name sorts lexicographically.
    candidates.sort_by(|a, b| b.cmp(a));

    for name in candidates {
        let Some(day) = sidecar_date(&name) else {
            continue;
        };
        let path = dir.join(&name);

        // Same posture as the CSV gate below: a manifest must be a regular
        // file of a plausible size before it is read at all.
        let meta = match tokio::fs::symlink_metadata(&path).await {
            Ok(meta) if meta.is_file() => meta,
            Ok(other) => {
                tracing::warn!(manifest = %name, filetype = ?other.file_type(), "export manifest is not a regular file");
                continue;
            }
            Err(err) => {
                tracing::warn!(%err, manifest = %name, "unreadable export manifest");
                continue;
            }
        };
        if meta.len() > MAX_MANIFEST_BYTES {
            tracing::warn!(
                manifest = %name,
                size = meta.len(),
                "export manifest is implausibly large"
            );
            continue;
        }

        let text = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(%err, manifest = %name, "unreadable export manifest");
                continue;
            }
        };
        let manifest: Manifest = match serde_json::from_slice(&text) {
            Ok(manifest) => manifest,
            Err(err) => {
                tracing::warn!(%err, manifest = %name, "malformed export manifest");
                continue;
            }
        };

        // The manifest must name a real export file for its own day.
        if export_date(&manifest.file) != Some(day)
            || NaiveDate::parse_from_str(&manifest.day, "%Y-%m-%d").ok() != Some(day)
        {
            tracing::warn!(
                manifest = %name,
                file = %manifest.file,
                day = %manifest.day,
                "export manifest disagrees with its own filename"
            );
            continue;
        }

        // `symlink_metadata` so a symlinked CSV is refused here exactly as
        // the serving path would refuse it, rather than linking to a 404.
        let csv = dir.join(&manifest.file);
        match tokio::fs::symlink_metadata(&csv).await {
            Ok(meta) if meta.is_file() => {}
            Ok(meta) => {
                tracing::warn!(file = %manifest.file, filetype = ?meta.file_type(), "export target is not a regular file");
                continue;
            }
            Err(err) => {
                tracing::warn!(%err, file = %manifest.file, "exported CSV is missing");
                continue;
            }
        }

        return Some(LatestExport {
            href: format!("{base}/files/{}", manifest.file),
            filename: manifest.file,
            rows: manifest.rows,
        });
    }
    None
}

/// Serve a daily export file: `GET /files/geofeed-YYYY-MM-DD.csv`.
///
/// The filename is validated strictly first, so the join against the
/// export directory can never escape it, and only a regular file is
/// served: a symlink, directory or fifo planted in the export dir is a
/// 404, never its target.
///
/// The `immutable` directive is honest because the export task enforces
/// the invariant — it refuses to rewrite a committed day unless run with
/// `--force`, so a dated URL names one fixed set of bytes.
async fn serve_export(
    State(state): State<AppState>,
    PathParam(name): PathParam<String>,
) -> Result<Response, StatusCode> {
    let Some(dir) = state.export_dir.as_ref() else {
        return Err(StatusCode::NOT_FOUND);
    };
    if !is_export_filename(&name) {
        return Err(StatusCode::NOT_FOUND);
    }
    let path = dir.join(&name);
    // `symlink_metadata` so a symlink is reported as a symlink here
    // rather than resolved into whatever it points at.
    let meta = tokio::fs::symlink_metadata(&path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            StatusCode::NOT_FOUND
        } else {
            tracing::error!(%err, file = %name, "stat-ing export file failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    })?;
    if !meta.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    let bytes = tokio::fs::read(&path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            StatusCode::NOT_FOUND
        } else {
            tracing::error!(%err, file = %name, "reading export file failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    })?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.geofeed+csv".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (
                header::CACHE_CONTROL,
                "public, max-age=86400, immutable".to_string(),
            ),
        ],
        bytes,
    )
        .into_response())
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

/// Builds the Geofeeds router mounted at `base`.
///
/// `db` is the database handle to resolve against. Pass `None` when no
/// database is configured: the router still mounts (so the app-switcher link
/// resolves) but renders a "not configured" page and error fragments instead
/// of performing lookups.
///
/// `rdap_base` is the RDAP Explorer's mount base (e.g. `/rdap-explorer`),
/// used to build the inline "( RDAP )" links on every result address. It is
/// normalized the same way as `base`.
///
/// `my_ip_base` is the my-ip app's mount base (e.g. `/my-ip`), used for the
/// How-to-use panel's "your address" link. Normalized the same way; when the
/// my-ip app is not mounted the link simply never appears.
///
/// `export_dir` is the directory holding the daily `geofeed-YYYY-MM-DD.csv`
/// files written by the `geofeed-export` task, served under
/// `/files/{filename}`. Pass `None` when no export directory is configured:
/// the route still mounts but always answers 404.
pub fn router(
    base: &str,
    db: Option<Db>,
    rdap_base: &str,
    my_ip_base: &str,
    export_dir: Option<PathBuf>,
) -> Router {
    let base = normalize_base(base);
    let rdap_base = normalize_base(rdap_base);
    let my_ip_base = normalize_base(my_ip_base);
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
        export_dir,
    };

    let app = Router::new()
        .route("/", get(render_explorer))
        .route("/api/geofeeds", get(lookup))
        .route("/api/settings", post(save_settings))
        .route("/files/{name}", get(serve_export))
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
        let net = classify(" 8.8.8.8 ").unwrap();
        // THEN it is a /32 host network
        assert_eq!(net.to_string(), "8.8.8.8/32");
        assert_eq!(kind_label(&net), "IPv4 address");
    }

    #[test]
    fn classify_accepts_a_bare_ipv6() {
        let net = classify("2001:db8::1").unwrap();
        assert_eq!(net.prefix_len(), 128);
        assert_eq!(kind_label(&net), "IPv6 address");
    }

    #[test]
    fn classify_accepts_cidrs() {
        let v4 = classify("192.0.2.0/24").unwrap();
        assert_eq!(v4.prefix_len(), 24);
        assert_eq!(kind_label(&v4), "IPv4 CIDR");

        let v6 = classify("2001:db8::/32").unwrap();
        assert_eq!(v6.prefix_len(), 32);
        assert_eq!(kind_label(&v6), "IPv6 CIDR");
    }

    #[test]
    fn classify_canonicalizes_host_bits() {
        // GIVEN a CIDR with host bits set
        // WHEN classified
        let net = classify("192.0.2.5/24").unwrap();
        // THEN ipnet normalizes it to the network address
        assert_eq!(net.to_string(), "192.0.2.0/24");
    }

    #[test]
    fn classify_rejects_garbage_and_empty() {
        assert!(classify("").is_err());
        assert!(classify("   ").is_err());
        assert!(classify("not a resource").is_err());
        assert!(classify("192.0.2.0/33").is_err());
        // An ASN is not a geofeed query.
        assert!(classify("AS65551").is_err());
    }

    /// The text a field renders, buttons aside.
    fn shown(field: &CopyField) -> String {
        field
            .parts
            .iter()
            .map(|p| format!("{}{}", p.prefix, p.value))
            .collect()
    }

    /// The (value, label, prefix) triples a field's copy buttons carry.
    /// The prefix is where each button sits: `" ("` on a code means its
    /// button is inside the parentheses, next to the code it copies.
    fn buttons(field: &CopyField) -> Vec<(&str, &str, &str)> {
        field
            .parts
            .iter()
            .filter_map(|p| p.button.map(|l| (p.value.as_str(), l, p.prefix.as_str())))
            .collect()
    }

    #[test]
    fn country_field_resolves_known_codes() {
        // GIVEN a valid alpha-2 code
        // WHEN enriched server-side
        let field = country_field(Some("US"));
        // THEN the cell reads "Name (CC)" and both halves copy separately
        assert_eq!(shown(&field), "United States of America (US)");
        assert_eq!(
            buttons(&field),
            vec![
                ("United States of America", "country name", ""),
                ("US", "country code", " ("),
            ]
        );
    }

    #[test]
    fn country_field_falls_back_for_unknown_and_missing() {
        // GIVEN an unknown code: no name to copy, the code alone is
        let unknown = country_field(Some("ZZ"));
        assert_eq!(shown(&unknown), "ZZ");
        assert_eq!(buttons(&unknown), vec![("ZZ", "country code", "")]);

        // AND a missing code: an em dash with nothing to copy
        let missing = country_field(None);
        assert_eq!(shown(&missing), "—");
        assert!(buttons(&missing).is_empty());

        // AND an empty code is absent too — never a button that copies
        // nothing
        let empty = country_field(Some(""));
        assert_eq!(shown(&empty), "—");
        assert!(buttons(&empty).is_empty());
    }

    #[test]
    fn country_field_folds_lowercase_codes() {
        // GIVEN a lowercase code (the schema uppercases on write, but the
        // lookup should be as tolerant as the region lookup)
        // WHEN enriched
        let field = country_field(Some("us"));
        // THEN it resolves to the canonical name and uppercase code
        assert_eq!(shown(&field), "United States of America (US)");
        assert_eq!(buttons(&field)[1], ("US", "country code", " ("));
    }

    #[test]
    fn region_field_resolves_subdivisions() {
        // GIVEN an ISO 3166-2 region code
        // WHEN enriched server-side
        let field = region_field(Some("US-CA"));
        // THEN the subdivision name comes with it, both parts copyable,
        // the code's button inside the parentheses
        assert_eq!(shown(&field), "California (US-CA)");
        assert_eq!(
            buttons(&field),
            vec![
                ("California", "region name", ""),
                ("US-CA", "region code", " ("),
            ]
        );
    }

    #[test]
    fn region_field_falls_back_for_unknown_and_missing() {
        let unknown = region_field(Some("US-ZZ"));
        assert_eq!(shown(&unknown), "US-ZZ");
        assert_eq!(buttons(&unknown), vec![("US-ZZ", "region code", "")]);

        let nonsense = region_field(Some("nonsense"));
        assert_eq!(shown(&nonsense), "nonsense");
        assert_eq!(buttons(&nonsense), vec![("nonsense", "region code", "")]);

        let missing = region_field(None);
        assert_eq!(shown(&missing), "—");
        assert!(buttons(&missing).is_empty());

        let empty = region_field(Some(""));
        assert_eq!(shown(&empty), "—");
        assert!(buttons(&empty).is_empty());
    }

    #[test]
    fn value_field_offers_one_button_and_absent_offers_none() {
        // GIVEN a present value
        let city = value_field(Some("Mountain View"), "city");
        // THEN it shows the value with a single copy button
        assert_eq!(shown(&city), "Mountain View");
        assert_eq!(buttons(&city), vec![("Mountain View", "city", "")]);

        // AND an empty string is treated as absent: nothing to copy
        let empty = value_field(Some(""), "postal code");
        assert_eq!(shown(&empty), "—");
        assert!(buttons(&empty).is_empty());

        // AND a missing value likewise
        let missing = value_field(None, "postal code");
        assert_eq!(shown(&missing), "—");
        assert!(buttons(&missing).is_empty());
    }

    #[test]
    fn subdivision_name_is_case_insensitive_on_input() {
        // GIVEN a lowercase region code
        // WHEN looked up
        // THEN it still resolves (stored codes are canonical, but be tolerant)
        assert_eq!(subdivision_name("us-ca"), Some("California"));
    }

    #[test]
    fn fmt_datetime_renders_utc_timestamps() {
        let ts = DateTime::parse_from_rfc3339("2026-03-04T05:06:07Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(fmt_datetime(ts), "2026-03-04 05:06:07 UTC");
    }

    #[test]
    fn addr_qtype_follows_address_family() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(addr_qtype(v4), "ip_v4_addr");
        assert_eq!(addr_qtype(v6), "ip_v6_addr");
    }

    #[test]
    fn rdap_href_builds_address_links() {
        let link = rdap_href("/rdap-explorer", "192.0.2.1", "ip_v4_addr");
        assert_eq!(link, "/rdap-explorer?query=192.0.2.1&type=ip_v4_addr");
    }

    #[test]
    fn rdap_handoff_href_hands_the_resource_to_auto_detect() {
        // GIVEN the raw entered resource, a CIDR with a slash
        // WHEN the handoff link is built
        let link = rdap_handoff_href("/rdap-explorer", "192.0.2.0/24");
        // THEN the resource arrives unchanged and the explorer picks the type
        assert_eq!(link, "/rdap-explorer?query=192.0.2.0%2F24&type=auto");

        // AND a bare address is handed over the same way
        assert_eq!(
            rdap_handoff_href("/rdap-explorer", "240.0.0.1"),
            "/rdap-explorer?query=240.0.0.1&type=auto"
        );
    }

    #[test]
    fn counted_uses_the_explicit_plural() {
        assert_eq!(
            counted(1, "contained geofeed entry", "contained geofeed entries"),
            "1 contained geofeed entry"
        );
        assert_eq!(
            counted(2, "contained geofeed entry", "contained geofeed entries"),
            "2 contained geofeed entries"
        );
    }

    #[test]
    fn cap_flags_truncation_and_keeps_the_limit() {
        // GIVEN a page one row over the cap
        let rows = vec![1, 2, 3];
        // WHEN capped at two
        let (kept, truncated) = cap(rows, 2);
        // THEN the extra row is dropped and truncation is flagged
        assert_eq!(kept, vec![1, 2]);
        assert!(truncated);

        // AND a page at or under the cap is not flagged
        let (kept, truncated) = cap(vec![1, 2], 2);
        assert_eq!(kept, vec![1, 2]);
        assert!(!truncated);
    }

    #[test]
    fn entries_summary_marks_truncation() {
        assert_eq!(entries_summary(3, false), "3 contained geofeed entries");
        assert_eq!(
            entries_summary(200, true),
            "200 contained geofeed entries (truncated)"
        );
    }

    #[test]
    fn errors_summary_lists_only_nonempty_categories() {
        // GIVEN all three fallback categories populated
        // WHEN summarized
        let s = errors_summary(2, 1, 3);
        // THEN each non-empty category appears with its count
        assert_eq!(
            s,
            "no entries — 2 geofeed errors, 1 RDAP error, 3 RDAP results"
        );

        // AND a single category shows alone
        assert_eq!(errors_summary(0, 1, 0), "no entries — 1 RDAP error");
    }

    #[test]
    fn is_export_filename_accepts_valid_dated_names() {
        // GIVEN well-formed dated export names
        // THEN they validate
        assert!(is_export_filename("geofeed-2026-12-14.csv"));
        assert!(is_export_filename("geofeed-2026-01-02.csv"));
    }

    #[test]
    fn is_export_filename_rejects_traversal_and_foreign_names() {
        // GIVEN traversal attempts, loose shapes, and foreign files
        for name in [
            "..",
            "../../etc/passwd",
            "..%2f..%2fetc%2fpasswd",
            "geofeed-2026-12-14.csv/",
            "/geofeed-2026-12-14.csv",
            "geofeed-2026-1-2.csv",
            "geofeed-2026-12-14.CSV",
            "geofeed-2026-13-01.csv",
            "geofeed-2026-02-30.csv",
            "geofeed-20261214.csv",
            "geofeed-2026-12-14.csvx",
            "other-2026-12-14.csv",
            "",
        ] {
            // WHEN validated
            // THEN none pass
            assert!(!is_export_filename(name), "{name} must be rejected");
        }
    }

    // --- latest_export: the publication manifest ----------------------

    fn date(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).expect("valid date")
    }

    /// A uniquely-named scratch export dir containing `files`.
    fn scratch_export_dir(tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "geofeeds-latest-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        for (name, content) in files {
            std::fs::write(dir.join(name), content).expect("write");
        }
        dir
    }

    /// A well-formed manifest body for the given file/day/count.
    fn manifest(file: &str, day: &str, rows: u64) -> String {
        serde_json::json!({
            "file": file,
            "day": day,
            "rows": rows,
            "bytes": 207_341,
            "generated_at": "2026-12-14T06:00:00+00:00",
        })
        .to_string()
    }

    #[test]
    fn export_date_and_sidecar_date_do_not_overlap() {
        // GIVEN the two halves of one day
        // THEN each parses only its own kind
        assert_eq!(
            export_date("geofeed-2026-12-14.csv"),
            Some(date(2026, 12, 14))
        );
        assert_eq!(
            sidecar_date("geofeed-2026-12-14.meta.json"),
            Some(date(2026, 12, 14))
        );
        assert_eq!(export_date("geofeed-2026-12-14.meta.json"), None);
        assert_eq!(sidecar_date("geofeed-2026-12-14.csv"), None);
        assert_eq!(sidecar_date("notes.meta.json"), None);
    }

    #[tokio::test]
    async fn latest_export_picks_the_newest_valid_manifest() {
        // GIVEN two published days
        let dir = scratch_export_dir(
            "newest",
            &[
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
            ],
        );

        // WHEN the newest export is resolved under a mounted base
        let latest = latest_export(&dir, "/geofeeds")
            .await
            .expect("an export is published");

        // THEN the newest day wins, with its row count and a mounted href
        assert_eq!(latest.filename, "geofeed-2026-12-14.csv");
        assert_eq!(latest.rows, 5757);
        assert_eq!(latest.href, "/geofeeds/files/geofeed-2026-12-14.csv");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[tokio::test]
    async fn a_csv_without_a_manifest_is_not_published() {
        // GIVEN a committed CSV and no manifest
        let dir = scratch_export_dir("csv-only", &[("geofeed-2026-12-14.csv", "x\n")]);
        // THEN there is nothing to link
        assert!(latest_export(&dir, "").await.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[tokio::test]
    async fn a_manifest_without_its_csv_is_not_published() {
        // GIVEN a manifest whose CSV has gone missing
        let dir = scratch_export_dir(
            "csv-missing",
            &[(
                "geofeed-2026-12-14.meta.json",
                &manifest("geofeed-2026-12-14.csv", "2026-12-14", 3),
            )],
        );
        // THEN the link would be dead, so nothing is published
        assert!(latest_export(&dir, "").await.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_csv_is_not_published() {
        // GIVEN a manifest naming a CSV that is a symlink to something else
        let dir = scratch_export_dir("symlink", &[("elsewhere.txt", "secret\n")]);
        std::os::unix::fs::symlink(
            dir.join("elsewhere.txt"),
            dir.join("geofeed-2026-12-14.csv"),
        )
        .expect("symlink");
        std::fs::write(
            dir.join("geofeed-2026-12-14.meta.json"),
            manifest("geofeed-2026-12-14.csv", "2026-12-14", 1),
        )
        .expect("write manifest");

        // THEN it is refused exactly as the serving path would refuse it
        assert!(latest_export(&dir, "").await.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[tokio::test]
    async fn a_malformed_manifest_falls_through_to_the_previous_day() {
        // GIVEN a corrupt newest manifest over a valid older one
        let dir = scratch_export_dir(
            "malformed",
            &[
                ("geofeed-2026-12-13.csv", "x\n"),
                (
                    "geofeed-2026-12-13.meta.json",
                    &manifest("geofeed-2026-12-13.csv", "2026-12-13", 42),
                ),
                ("geofeed-2026-12-14.meta.json", "{ not json"),
            ],
        );

        // WHEN resolved
        let latest = latest_export(&dir, "")
            .await
            .expect("the previous day is still published");

        // THEN one bad file does not kill the link
        assert_eq!(latest.filename, "geofeed-2026-12-13.csv");
        assert_eq!(latest.rows, 42);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[tokio::test]
    async fn a_manifest_that_disagrees_with_itself_is_rejected() {
        // GIVEN a manifest whose `file` names another day
        let dir = scratch_export_dir(
            "disagree-file",
            &[
                ("geofeed-2026-12-13.csv", "x\n"),
                (
                    "geofeed-2026-12-14.meta.json",
                    &manifest("geofeed-2026-12-13.csv", "2026-12-14", 1),
                ),
            ],
        );
        assert!(
            latest_export(&dir, "").await.is_none(),
            "a cross-day file must be rejected"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");

        // GIVEN a manifest whose `day` field contradicts its filename
        let dir = scratch_export_dir(
            "disagree-day",
            &[
                ("geofeed-2026-12-14.csv", "x\n"),
                (
                    "geofeed-2026-12-14.meta.json",
                    &manifest("geofeed-2026-12-14.csv", "2020-01-01", 1),
                ),
            ],
        );
        assert!(
            latest_export(&dir, "").await.is_none(),
            "a contradictory day must be rejected"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[tokio::test]
    async fn a_manifest_cannot_point_outside_the_export_dir() {
        // GIVEN a manifest whose `file` is a traversal
        let dir = scratch_export_dir(
            "traversal",
            &[(
                "geofeed-2026-12-14.meta.json",
                &manifest("../../etc/passwd", "2026-12-14", 1),
            )],
        );
        // THEN it never validates, so no href is ever built for it
        assert!(latest_export(&dir, "").await.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[tokio::test]
    async fn latest_export_is_none_for_an_empty_or_missing_dir() {
        // GIVEN an export dir with nothing of ours in it
        let dir = scratch_export_dir("empty", &[("notes.txt", "x"), ("notes.meta.json", "{}")]);
        assert!(latest_export(&dir, "").await.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");

        // AND a directory that does not exist at all
        let missing = std::env::temp_dir().join(format!(
            "geofeeds-latest-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        assert!(latest_export(&missing, "").await.is_none());
    }

    #[tokio::test]
    async fn a_manifest_with_unknown_fields_still_works() {
        // GIVEN a manifest carrying fields this app has never heard of —
        // the forward-compatibility both READMEs promise
        let dir = scratch_export_dir(
            "forward-compat",
            &[
                ("geofeed-2026-12-14.csv", "x\n"),
                (
                    "geofeed-2026-12-14.meta.json",
                    r#"{"file":"geofeed-2026-12-14.csv","day":"2026-12-14","rows":9,"bytes":12,"generated_at":"2026-12-14T06:00:00+00:00","schema_version":2,"a_future_field":"ignored"}"#,
                ),
            ],
        );

        // WHEN resolved
        let latest = latest_export(&dir, "")
            .await
            .expect("unknown fields must not break the reader");

        // THEN the known fields still drive the link
        assert_eq!(latest.filename, "geofeed-2026-12-14.csv");
        assert_eq!(latest.rows, 9);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[tokio::test]
    async fn an_oversized_manifest_is_refused_before_it_is_read() {
        // GIVEN a *valid* manifest padded past the size cap — so a
        // rejection here can only come from the cap, not the JSON parse
        let dir = scratch_export_dir("oversized", &[("geofeed-2026-12-14.csv", "x\n")]);
        let padding = "y".repeat(MAX_MANIFEST_BYTES as usize);
        let json = format!(
            r#"{{"file":"geofeed-2026-12-14.csv","day":"2026-12-14","rows":1,"bytes":1,"generated_at":"2026-12-14T06:00:00+00:00","pad":"{padding}"}}"#
        );
        assert!(json.len() as u64 > MAX_MANIFEST_BYTES);
        std::fs::write(dir.join("geofeed-2026-12-14.meta.json"), json).expect("write");

        // THEN it is refused
        assert!(latest_export(&dir, "").await.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_manifest_is_not_read() {
        // GIVEN a manifest that is a symlink to a valid manifest elsewhere
        let dir = scratch_export_dir(
            "manifest-symlink",
            &[
                ("geofeed-2026-12-14.csv", "x\n"),
                (
                    "real.json",
                    r#"{"file":"geofeed-2026-12-14.csv","day":"2026-12-14","rows":1,"bytes":1,"generated_at":"2026-12-14T06:00:00+00:00"}"#,
                ),
            ],
        );
        std::os::unix::fs::symlink(
            dir.join("real.json"),
            dir.join("geofeed-2026-12-14.meta.json"),
        )
        .expect("symlink");

        // THEN it is refused, exactly as a symlinked CSV is
        assert!(latest_export(&dir, "").await.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
