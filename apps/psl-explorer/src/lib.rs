//! PSL Extractor app: resolve a domain name to its public suffix and explain
//! the Public Suffix List rule that produced it.
//!
//! Unlike the dns/rdap explorers (which look up in the browser via WASM),
//! resolution runs server-side against the `psl_entries` table through
//! [`db::psl::resolve`]. The page posts the query over HTMX and swaps an HTML
//! result fragment into the Results panel; the Summary history panel stays
//! client-side (Alpine + localStorage), same as the other explorers.
//!
//! See `apps/psl-explorer/README.md` for the full design notes.

use askama::Template;
use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Html,
    routing::{get, post},
};
use tower_http::services::ServeDir;
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::Level;
use ui_components::{ProgressBar, TextInput, Theme, ThemeAppSelect};

use db::Db;
use db::psl::{self, PslEntryKind, PslScope, RdapScope};

/// RFC 1035 max domain name length.
const NAME_MAX: usize = 253;

/// Shared request state: the mount base, the optional database handle, and the
/// RDAP Explorer's mount base used to build the inline RDAP links.
///
/// The handle is `None` when the gateway started without a usable
/// `DATABASE_URL`. The router is still mounted in that case so the app-switcher
/// link resolves to a clear "not configured" page rather than a bare 404.
#[derive(Clone)]
struct AppState {
    base: String,
    db: Option<Db>,
    rdap_base: String,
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
    normalized: String,
    public_suffix: String,
    registrable_domain: Option<String>,
    rdap_suffix_href: String,
    rdap_registrable_href: Option<String>,
    matched_entry: String,
    kind_label: &'static str,
    explanation: String,
    provenance: Option<(String, String)>,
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

/// Outcome of validating a raw query name before resolution.
enum Validated {
    /// The trimmed input plus its IDNA-normalized A-label form.
    Ok { trimmed: String, ascii: String },
    /// A user-facing reason the input is unusable.
    Invalid(String),
}

/// Trim, length-check, and IDNA-normalize a raw query name.
///
/// Mirrors the normalization `db::psl` applies internally (trim, one trailing
/// dot, `idna::domain_to_ascii`) so the displayed A-label form matches what
/// was actually matched against. Because `idna` (UTS #46) is lenient — it
/// keeps spaces and stray punctuation rather than rejecting them — the
/// normalized form gets a structural check too, so "clearly not a domain"
/// is reported as invalid rather than as a no-match. The length limit is
/// enforced on the normalized form as well, since punycode expands.
fn validate_name(raw: &str) -> Validated {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Validated::Invalid("Enter a domain name.".to_string());
    }
    if trimmed.chars().count() > NAME_MAX {
        return Validated::Invalid(format!(
            "Domain name is too long (max {NAME_MAX} characters)."
        ));
    }
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    match idna::domain_to_ascii(stripped) {
        Ok(ascii) if ascii.len() > NAME_MAX => Validated::Invalid(format!(
            "\"{trimmed}\" normalizes beyond the {NAME_MAX}-character limit."
        )),
        Ok(ascii) if is_valid_alabels(&ascii) => Validated::Ok {
            trimmed: trimmed.to_string(),
            ascii,
        },
        _ => Validated::Invalid(format!("\"{trimmed}\" is not a valid domain name.")),
    }
}

/// Whether a normalized name is structurally a domain: non-empty labels of
/// alphanumerics, hyphens, or underscores (each at most 63 bytes per RFC 1035),
/// with no leading/trailing hyphen.
///
/// Underscores are allowed because they appear in real hostnames (e.g.
/// `_dmarc.example.com`) even though the PSL itself never contains them.
fn is_valid_alabels(ascii: &str) -> bool {
    !ascii.is_empty()
        && ascii.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// The display label for a matched rule's kind.
fn kind_label(kind: PslEntryKind) -> &'static str {
    match kind {
        PslEntryKind::Normal => "Plain suffix",
        PslEntryKind::Wildcard => "Wildcard",
        PslEntryKind::Exception => "Exception",
    }
}

/// A plain-language summary of how the matched rule produced the suffix.
fn rule_summary(scope: &PslScope) -> String {
    match scope.kind {
        PslEntryKind::Normal => match scope.registrable_domain.as_deref() {
            Some(reg) => format!(
                "Plain suffix rule: \"{}\" is a public suffix, so \"{}\" is registrable.",
                scope.matched_entry, reg
            ),
            None => format!(
                "Plain suffix rule: \"{}\" is a public suffix, and the queried name is \
                 exactly that suffix — there is nothing registrable to its left.",
                scope.matched_entry
            ),
        },
        PslEntryKind::Wildcard => {
            let base = scope
                .public_suffix
                .split_once('.')
                .map(|(_, rest)| rest)
                .unwrap_or("(root)");
            format!(
                "Wildcard rule: \"{}\" makes any single label under \"{}\" a public \
                 suffix, so \"{}\" is one.",
                scope.matched_entry, base, scope.public_suffix
            )
        }
        PslEntryKind::Exception => {
            let registrable = scope
                .registrable_domain
                .as_deref()
                .unwrap_or(&scope.public_suffix);
            format!(
                "Exception rule: \"{}\" overrides the wildcard above it, so the public \
                 suffix here is \"{}\" and \"{}\" is registrable.",
                scope.matched_entry, scope.public_suffix, registrable
            )
        }
    }
}

fn render_error(_: askama::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

/// Build a same-tab RDAP Explorer link that runs a domain query on `value`.
///
/// The RDAP Explorer auto-runs a lookup when opened with a `?query=` param, so
/// a plain anchor is enough to trigger it. `value` is percent-encoded even
/// though normalized A-labels are already URL-safe, as a defensive measure.
fn rdap_href(rdap_base: &str, value: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("query", value)
        .append_pair("type", "domain")
        .finish();
    format!("{rdap_base}?{query}")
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

    let search_input = TextInput::new("name")
        .placeholder("example.com")
        .x_model("query")
        .enter_activates("#extract-btn");

    let page = Explorer {
        search_input_html: search_input.render().map_err(render_error)?,
        progress_bar_html: ProgressBar.render().map_err(render_error)?,
        theme_app_html,
        theme,
        base: state.base,
        home_url,
    };
    // The page embeds the inline app JS, so it must never be cached — a stale
    // copy would ship old logic.
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Html(page.render().map_err(render_error)?)))
}

#[derive(serde::Deserialize)]
struct ExtractParams {
    #[serde(default)]
    name: String,
}

/// HTMX fragment endpoint: resolve `?name=` and render the result fragment.
///
/// User-level outcomes (invalid input, no suffix found, malformed query
/// string) render as an error fragment with status 200 so the browser always
/// swaps something in; only a database failure returns 5xx.
async fn extract(
    State(state): State<AppState>,
    params: Result<Query<ExtractParams>, axum::extract::rejection::QueryRejection>,
) -> Result<Html<String>, StatusCode> {
    // A malformed query string (bad percent-encoding, non-UTF-8 bytes) would
    // otherwise be a bare 400 text rejection with no fragment. Render the
    // error fragment instead, per the always-swap-something contract.
    let name = match params {
        Ok(Query(p)) => p.name,
        Err(_) => {
            tracing::debug!("extract: malformed query string rejected");
            return render_error_fragment("Invalid request parameters.".to_string());
        }
    };

    let (queried, normalized) = match validate_name(&name) {
        Validated::Ok { trimmed, ascii } => (trimmed, ascii),
        Validated::Invalid(message) => return render_error_fragment(message),
    };

    // No database handle means the extractor was never configured; report it
    // as a swap-able error fragment rather than failing.
    let Some(db) = state.db.as_ref() else {
        return render_error_fragment(
            "PSL Extractor is not configured: the server has no DATABASE_URL. \
             Set it and restart to enable lookups."
                .to_string(),
        );
    };

    let scope = psl::resolve(db, &normalized, RdapScope::All)
        .await
        .map_err(|e| {
            tracing::error!(%e, name = %normalized, "psl resolve failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let Some(scope) = scope else {
        return render_error_fragment(format!(
            "No public suffix found for \"{queried}\" (the name is outside the ICANN \
             Public Suffix List)."
        ));
    };

    // Compute the explanation before moving the scope fields out.
    let explanation = rule_summary(&scope);
    // Provenance is a nicety: a failed read just omits the rows rather than
    // failing the lookup — but log it so a broken column isn't invisible.
    let provenance = psl::list_provenance(db).await.unwrap_or_else(|e| {
        tracing::warn!(%e, "psl provenance read failed");
        None
    });

    // Build the inline RDAP links before moving the scope fields out. The
    // public-suffix link uses the bare suffix (no leading dot) so the bootstrap
    // sends it to IANA's TLD record rather than the registry.
    let rdap_suffix_href = rdap_href(&state.rdap_base, &scope.public_suffix);
    let rdap_registrable_href = scope
        .registrable_domain
        .as_deref()
        .map(|reg| rdap_href(&state.rdap_base, reg));

    let fragment = ResultFound {
        queried,
        normalized,
        public_suffix: scope.public_suffix,
        registrable_domain: scope.registrable_domain,
        rdap_suffix_href,
        rdap_registrable_href,
        matched_entry: scope.matched_entry,
        kind_label: kind_label(scope.kind),
        explanation,
        provenance,
    };
    Ok(Html(fragment.render().map_err(render_error)?))
}

fn render_error_fragment(message: String) -> Result<Html<String>, StatusCode> {
    let fragment = ResultError { message };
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

/// Builds the PSL Extractor router mounted at `base`.
///
/// `db` is the database handle to resolve against. Pass `None` when no
/// database is configured: the router still mounts (so the app-switcher link
/// resolves) but renders a "not configured" page and error fragments instead
/// of performing lookups.
///
/// `rdap_base` is the RDAP Explorer's mount base (e.g. `/rdap-explorer`),
/// used to build the inline "( RDAP )" links on the suffix and registrable
/// domain. It is normalized the same way as `base`.
pub fn router(base: &str, db: Option<Db>, rdap_base: &str) -> Router {
    let base = normalize_base(base);
    let rdap_base = normalize_base(rdap_base);
    let url_base = if base == "/" {
        String::new()
    } else {
        base.clone()
    };

    let state = AppState {
        base: url_base,
        db,
        rdap_base,
    };

    let app = Router::new()
        .route("/", get(render_explorer))
        .route("/api/extract", get(extract))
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

    fn scope(kind: PslEntryKind, suffix: &str, registrable: Option<&str>, entry: &str) -> PslScope {
        PslScope {
            public_suffix: suffix.to_string(),
            registrable_domain: registrable.map(str::to_string),
            matched_entry: entry.to_string(),
            kind,
        }
    }

    #[test]
    fn validate_accepts_a_plain_domain() {
        // GIVEN a well-formed domain
        // WHEN validated
        let result = validate_name("  Example.COM  ");
        // THEN it normalizes to lowercase A-labels with the trim preserved
        match result {
            Validated::Ok { trimmed, ascii } => {
                assert_eq!(trimmed, "Example.COM");
                assert_eq!(ascii, "example.com");
            }
            Validated::Invalid(msg) => panic!("expected ok, got {msg}"),
        }
    }

    #[test]
    fn validate_strips_a_single_trailing_dot() {
        // GIVEN a name with one trailing dot
        match validate_name("example.com.") {
            Validated::Ok { ascii, .. } => assert_eq!(ascii, "example.com"),
            Validated::Invalid(msg) => panic!("expected ok, got {msg}"),
        }
    }

    #[test]
    fn validate_normalizes_unicode_to_alabels() {
        // GIVEN a Unicode domain
        match validate_name("тест.рф") {
            Validated::Ok { ascii, .. } => assert_eq!(ascii, "xn--e1aybc.xn--p1ai"),
            Validated::Invalid(msg) => panic!("expected ok, got {msg}"),
        }
    }

    #[test]
    fn validate_rejects_empty_input() {
        // GIVEN blank input
        // THEN it is rejected with a clear message
        match validate_name("   ") {
            Validated::Invalid(msg) => assert!(msg.contains("Enter a domain name")),
            Validated::Ok { .. } => panic!("expected invalid"),
        }
    }

    #[test]
    fn validate_rejects_overlong_names() {
        // GIVEN a name longer than 253 characters
        let long = format!("{}.com", "a".repeat(250));
        // THEN it is rejected as too long
        match validate_name(&long) {
            Validated::Invalid(msg) => assert!(msg.contains("too long")),
            Validated::Ok { .. } => panic!("expected invalid"),
        }
    }

    #[test]
    fn validate_rejects_invalid_idna() {
        // GIVEN input that is not a valid domain name
        match validate_name("not a domain!!") {
            Validated::Invalid(msg) => assert!(msg.contains("not a valid domain")),
            Validated::Ok { .. } => panic!("expected invalid"),
        }
    }

    #[test]
    fn validate_rejects_empty_labels() {
        // GIVEN a name with an empty label (idna keeps it; the structural
        // check must catch it)
        match validate_name("a..b.com") {
            Validated::Invalid(msg) => assert!(msg.contains("not a valid domain")),
            Validated::Ok { .. } => panic!("expected invalid"),
        }
    }

    #[test]
    fn validate_allows_underscore_hostnames() {
        // GIVEN a service hostname with an underscore
        match validate_name("_dmarc.example.com") {
            Validated::Ok { ascii, .. } => assert_eq!(ascii, "_dmarc.example.com"),
            Validated::Invalid(msg) => panic!("expected ok, got {msg}"),
        }
    }

    #[test]
    fn validate_rejects_overlong_after_normalization() {
        // GIVEN a name that fits 253 chars raw but punycode-expands beyond it
        let long = format!("{}.com", "ü".repeat(249));
        assert_eq!(long.chars().count(), 253);
        // THEN the normalized-length check rejects it
        match validate_name(&long) {
            Validated::Invalid(msg) => assert!(msg.contains("beyond the 253-character limit")),
            Validated::Ok { ascii, .. } => {
                panic!("expected invalid, normalized len {}", ascii.len())
            }
        }
    }

    #[test]
    fn validate_rejects_overlong_label() {
        // GIVEN a single label longer than the 63-byte RFC 1035 limit
        let long_label = format!("{}.com", "a".repeat(64));
        // THEN it is rejected as invalid rather than reaching the DB as a
        // never-matching candidate
        match validate_name(&long_label) {
            Validated::Invalid(msg) => assert!(msg.contains("not a valid domain")),
            Validated::Ok { .. } => panic!("expected invalid"),
        }
    }

    #[test]
    fn summary_explains_a_plain_rule() {
        let s = scope(
            PslEntryKind::Normal,
            "co.uk",
            Some("example.co.uk"),
            "co.uk",
        );
        let text = rule_summary(&s);
        assert!(text.contains("Plain suffix rule"));
        assert!(text.contains("co.uk"));
        // The queried name is registrable on top of the suffix, so the
        // explanation must say so rather than implying the name is the suffix.
        assert!(text.contains("example.co.uk"));
        assert!(text.contains("registrable"));
        assert!(!text.contains("itself a public suffix"));
    }

    #[test]
    fn summary_explains_a_plain_suffix_that_is_the_whole_name() {
        // GIVEN a query that is exactly the public suffix (no registrable
        // domain to its left)
        let s = scope(PslEntryKind::Normal, "com", None, "com");
        let text = rule_summary(&s);
        // THEN it explains there is nothing registrable
        assert!(text.contains("Plain suffix rule"));
        assert!(text.contains("com"));
        assert!(text.contains("nothing registrable"));
    }

    #[test]
    fn summary_explains_a_wildcard_rule() {
        let s = scope(PslEntryKind::Wildcard, "a.ck", Some("b.a.ck"), "*.ck");
        let text = rule_summary(&s);
        assert!(text.contains("Wildcard rule"));
        assert!(text.contains("*.ck"));
        assert!(text.contains("under \"ck\""));
    }

    #[test]
    fn summary_explains_an_exception_rule() {
        let s = scope(PslEntryKind::Exception, "ck", Some("www.ck"), "!www.ck");
        let text = rule_summary(&s);
        assert!(text.contains("Exception rule"));
        assert!(text.contains("!www.ck"));
        assert!(text.contains("www.ck"));
    }

    #[test]
    fn kind_labels_are_human_readable() {
        assert_eq!(kind_label(PslEntryKind::Normal), "Plain suffix");
        assert_eq!(kind_label(PslEntryKind::Wildcard), "Wildcard");
        assert_eq!(kind_label(PslEntryKind::Exception), "Exception");
    }

    #[test]
    fn rdap_href_builds_a_domain_query_link() {
        // GIVEN a base and a bare suffix value
        // WHEN the link is built
        let href = rdap_href("/rdap-explorer", "com");
        // THEN it is a same-tab domain query with the value and type encoded
        assert_eq!(href, "/rdap-explorer?query=com&type=domain");
    }

    #[test]
    fn rdap_href_percent_encodes_the_value() {
        // GIVEN a value that needs encoding (a space is defensive here)
        // WHEN the link is built
        let href = rdap_href("/rdap-explorer", "a b");
        // THEN the value is percent-encoded, not left raw
        assert_eq!(href, "/rdap-explorer?query=a+b&type=domain");
        assert!(!href.contains(' '));
    }

    #[test]
    fn rdap_href_with_root_base_stays_root_relative() {
        // GIVEN the root base (deliberately not collapsed to an empty string)
        // WHEN the link is built
        let href = rdap_href("/", "com");
        // THEN it stays root-relative rather than a bare "?query=…" that would
        // resolve against the current path and hit the wrong app
        assert_eq!(href, "/?query=com&type=domain");
    }
}
