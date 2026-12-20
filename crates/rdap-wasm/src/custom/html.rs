use std::net::IpAddr;

use icann_rdap_common::rdns::ip_to_reverse_dns;
use ipnet::IpNet;

/// Wraps the rendered parts in a top-level results container, tagged with
/// the in-page anchor `id` when `anchor` is non-empty so the result tree
/// can link to this response body.
pub(crate) fn render(parts: Vec<String>, anchor: &str) -> String {
    if anchor.is_empty() {
        div("data_result", parts)
    } else {
        div_id("data_result", parts, anchor)
    }
}

/// Joins non-empty parts into a classed `<div>`; empty when nothing to show.
pub(crate) fn div(cls: &str, parts: Vec<String>) -> String {
    let inner = parts
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("");
    if inner.is_empty() {
        return String::new();
    }
    format!("<div class=\"{cls}\">{inner}</div>")
}

/// Like [`div`], but tags the element with an in-page anchor `id` (from
/// [`super::anchor`]). Anchors are index-built and need no escaping. An
/// empty `id` (the "no anchors" path) falls back to a plain [`div`] so no
/// stray `id=""` is ever emitted.
pub(crate) fn div_id(cls: &str, parts: Vec<String>, id: &str) -> String {
    if id.is_empty() {
        return div(cls, parts);
    }
    let inner = parts
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("");
    if inner.is_empty() {
        return String::new();
    }
    format!("<div class=\"{cls}\" id=\"{id}\">{inner}</div>")
}

/// Renders the object-class heading, optionally followed by a mono name.
pub(crate) fn title(heading: &str, name: Option<&str>) -> String {
    match name {
        Some(n) => format!(
            "<h2 class=\"data_title\">{} {}</h2>",
            escape(heading),
            mono(n)
        ),
        None => format!("<h2 class=\"data_title\">{}</h2>", escape(heading)),
    }
}

/// Renders a titled section; empty when the body is empty.
pub(crate) fn section(title: &str, body: String) -> String {
    if body.is_empty() {
        return String::new();
    }
    format!(
        "<section class=\"data_section\"><h2 class=\"info_text\">{}</h2>{}</section>",
        escape(title),
        body
    )
}

/// Renders a two-column key/value table; empty when there are no rows.
pub(crate) fn kv_table(rows: &[String]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "<table class=\"data_table\"><tbody>{}</tbody></table>",
        rows.join("")
    )
}

/// A single key/value table row.
pub(crate) fn row(label: &str, value: &str) -> String {
    format!("<tr><td class=\"data_key\">{label}</td><td>{value}</td></tr>")
}

/// A key/value row whose value cell may break long unbroken strings
/// (emails, phone numbers) so the `fit-content` table can shrink to the
/// panel instead of overflowing on narrow screens.
pub(crate) fn row_wrapped(label: &str, value: &str) -> String {
    format!("<tr><td class=\"data_key\">{label}</td><td class=\"wrap_value\">{value}</td></tr>")
}

/// Wraps a value in monospace styling.
pub(crate) fn mono(s: &str) -> String {
    format!("<span class=\"mono_text\">{}</span>", escape(s))
}

/// A clickable in-page action that sets the query value and query type, then
/// triggers a lookup. `display` is pre-rendered inner HTML (trusted static
/// markup only). `value` and `query_type` come from untrusted RDAP responses
/// and are escaped for the single-quoted-JS-string-in-a-double-quoted-HTML-
/// attribute context of the `x-on:click` handler.
pub(crate) fn lookup_action(value: &str, query_type: &str, display: &str) -> String {
    format!(
        "<span class=\"in_page_action\" x-on:click=\"query = '{}'; queryType = '{}'; lookup()\">{}</span>",
        escape_js_attr(value),
        escape_js_attr(query_type),
        display
    )
}

/// Like [`lookup_action`], but adds a `title` tooltip on the clickable
/// span (shown by the browser on hover). The `title` is HTML-escaped.
pub(crate) fn lookup_action_titled(
    value: &str,
    query_type: &str,
    display: &str,
    title: &str,
) -> String {
    format!(
        "<span class=\"in_page_action\" title=\"{title}\" x-on:click=\"query = '{}'; queryType = '{}'; lookup()\">{}</span>",
        escape_js_attr(value),
        escape_js_attr(query_type),
        display,
        title = escape_attr(title),
    )
}

/// Escapes a value for embedding in a single-quoted JS string inside a
/// double-quoted HTML attribute.
///
/// JS-significant characters (`\`, `'`, line breaks) are backslash-escaped,
/// and HTML-significant characters are entity-encoded — the browser decodes
/// the entities before Alpine evaluates the JS, so entity-encoding quotes
/// alone would not be sufficient.
fn escape_js_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\r' => out.push_str("\\r"),
            '\n' | '\u{2028}' | '\u{2029}' => out.push_str("\\n"),
            '"' => out.push_str("&quot;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// The copy-to-clipboard icon (shown while not just-copied).
const COPY_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="copy-icon" x-show="!copied"><rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/></svg>"#;

/// The checkmark icon (shown for two seconds after a successful copy).
const CHECK_ICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="check-icon" x-show="copied"><path d="M20 6 9 17l-5-5"/></svg>"#;

/// A copy-to-clipboard button for `value` (phone numbers, emails).
/// Clicking copies the value via the `copyToClipboard` helper defined in
/// `layout.html` (async Clipboard API with an `execCommand` fallback for
/// non-secure contexts); the copy icon swaps to a checkmark for two
/// seconds, then swaps back so it can be clicked again. The value is
/// escaped for the JS string literal inside the Alpine click handler.
/// Empty values render nothing.
pub(crate) fn copy_button(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    format!(
        "<button type=\"button\" class=\"copy_btn\" title=\"Copy to clipboard\" x-data=\"{{ copied: false }}\" x-on:click=\"copyToClipboard('{js}').then(() => {{ copied = true; setTimeout(() => copied = false, 2000) }})\">{COPY_ICON_SVG}{CHECK_ICON_SVG}</button>",
        js = escape_js_attr(value),
    )
}

/// True when `url` uses an http(s) scheme. Guards against `javascript:` /
/// `data:` / other dangerous schemes arriving from untrusted RDAP responses
/// (a `download` attribute does not neutralize a `javascript:` href).
fn is_http_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Appends a copy-to-clipboard button (for `copy_value`) to an already
/// rendered value string, so the copy icon trails the value.
pub(crate) fn with_copy(rendered: String, copy_value: &str) -> String {
    format!("{rendered}{}", copy_button(copy_value))
}

/// Renders a URL as an external anchor that opens in a new browser tab.
/// Uses the `off_site_link` class and `rel="noopener noreferrer"` so the
/// opened page cannot reach back to this window. Non-http(s) URLs render
/// as nothing (the caller still shows the value as text).
pub(crate) fn off_site_link(url: &str) -> String {
    if !is_http_url(url) {
        return String::new();
    }
    format!(
        "<a class=\"off_site_link\" href=\"{href}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>",
        mono(url),
        href = escape_attr(url),
    )
}

/// A ⤓ (U+21E3) download anchor for a geofeed CSV URL. The `download`
/// attribute hints the browser to save the file instead of navigating.
/// Rendered next to the href value (not wrapping it) so the URL stays
/// visible as plain text. Non-http(s) URLs render as nothing.
pub(crate) fn geofeed_download_link(url: &str) -> String {
    if !is_http_url(url) {
        return String::new();
    }
    format!(
        "<a class=\"geofeed_download\" href=\"{href}\" download=\"geofeed.csv\" title=\"Download geofeed\">\u{21E3}</a>",
        href = escape_attr(url),
    )
}

/// Escapes a value for a double-quoted HTML attribute.
fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The RDAP RIR-search scope icon (an inline SVG) for a given scope name.
///
/// Recognised scopes: `top`, `up`, `down`, `bottom`. Returns an empty string
/// for anything else.
pub(crate) fn rdap_scope_icon(scope: &str) -> &'static str {
    match scope {
        "top" => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="rdap-icon rdap-top"><path d="m18 15-6-6-6 6"/><path d="m18 21-6-6-6 6"/><path d="M6 3h12"/></svg>"#
        }
        "up" => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="rdap-icon rdap-up"><path d="m18 15-6-6-6 6"/></svg>"#
        }
        "down" => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="rdap-icon rdap-down"><path d="m6 9 6 6 6-6"/></svg>"#
        }
        "bottom" => {
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="rdap-icon rdap-bottom"><path d="m6 9 6 6 6-6"/><path d="m6 3 6 6 6-6"/><path d="M6 21h12"/></svg>"#
        }
        _ => "",
    }
}

/// The four RDAP RIR-search scope icon links (top/up/down/bottom) for a
/// value, built on a base query-type code such as `ip_v4_addr`,
/// `ip_v6_cidr`, or `as_number` (the concrete codes are
/// `{base_code}_top`, `{base_code}_up`, `{base_code}_down`,
/// `{base_code}_bottom`). Each carries a hover tooltip describing the
/// navigation it performs.
pub(crate) fn scope_links(value: &str, base_code: &str) -> String {
    [
        ("top", "Top"),
        ("up", "Up"),
        ("down", "Down"),
        ("bottom", "Bottom"),
    ]
    .iter()
    .map(|(scope, tip)| {
        lookup_action_titled(
            value,
            &format!("{base_code}_{scope}"),
            rdap_scope_icon(scope),
            tip,
        )
    })
    .collect::<String>()
}

/// Renders a value as its lookup link followed by a parenthesis
/// containing the magnifier `⌕` (U+2315), the four scope icon links, and
/// any `extra` trailing cross-app links: `{link} (⌕{icons} {extra})` (a
/// space precedes `extra` when non-empty). `display` is the link's
/// pre-rendered inner HTML. Empty values render as plain display text (a
/// lookup on an empty query is meaningless).
///
/// This is the shared single-paren pattern behind [`addr_with_scopes`] and
/// [`asn_with_scopes`] (`extra` carries the trailing cross-app `PTR` /
/// `RDNS` / `AIM` / `GEO` links), so a reverse-DNS name can fold its
/// cross-app A/AAAA links into the same parenthesis as the scope icons.
pub(crate) fn lookup_with_scopes_extra(
    value: &str,
    base_code: &str,
    display: &str,
    extra: &str,
) -> String {
    if value.is_empty() {
        return display.to_string();
    }
    let icons = scope_links(value, base_code);
    let inner = if extra.is_empty() {
        format!("\u{2315}{icons}")
    } else {
        format!("\u{2315}{icons} {extra}")
    };
    format!("{} ({inner})", lookup_action(value, base_code, display))
}

/// Address/CIDR convenience wrapper around [`lookup_with_scopes_extra`]
/// where the link simply displays the value itself.
///
/// Bare addresses (a `base_code` ending in `_addr`) additionally get a
/// trailing cross-app reverse-query `PTR` link (see
/// [`ptr_query_link_html`]) and an in-page RDNS query link (see
/// [`rdns_query_link_html`]) appended after the scope icons. CIDRs and
/// other prefixes get neither, since a reverse query against a prefix is
/// meaningless.
///
/// Bare addresses *and* CIDRs both get the trailing cross-app `AIM` link
/// (see [`aim_query_link`]) followed by the cross-app `GEO` link (see
/// [`geofeed_query_link`]), so a bare address reads
/// `(⌕ … PTR RDNS AIM GEO)` and a prefix reads `(⌕ … AIM GEO)`. The
/// no-extra path renders byte-identically to [`lookup_with_scopes_extra`]
/// with an empty `extra`.
pub(crate) fn addr_with_scopes(value: &str, base_code: &str) -> String {
    if value.is_empty() {
        return mono(value);
    }
    let mut extras = Vec::new();
    if base_code.ends_with("_addr") {
        extras.push(ptr_query_link_html(value));
        extras.push(rdns_query_link_html(value));
    }
    extras.push(aim_query_link(value));
    extras.push(geofeed_query_link(value));
    let extra = extras
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    lookup_with_scopes_extra(value, base_code, &mono(value), &extra)
}

/// ASN convenience wrapper around [`lookup_with_scopes_extra`] that appends
/// the trailing cross-app `AIM` link, so the cell reads `(⌕ … AIM)`.
/// `display` is the link's pre-rendered inner HTML (typically `AS{n}`);
/// the query value is the bare number.
///
/// An empty `value` renders as bare `display` with no links, mirroring
/// [`addr_with_scopes`]'s empty handling (there is nothing to look up or
/// map).
pub(crate) fn asn_with_scopes(value: &str, display: &str) -> String {
    let aim = aim_query_link(value);
    lookup_with_scopes_extra(value, "as_number", display, &aim)
}

/// Percent-encodes a value for safe inclusion in a URL query component,
/// leaving only the RFC 3986 unreserved set (`A-Z a-z 0-9 - . _ ~`)
/// intact.
///
/// Applied to the host name *before* HTML-escaping the href so a hostile
/// RDAP `ldhName` (an unvalidated JSON string) cannot smuggle a query
/// metacharacter: a raw `#` would turn the rest into a fragment (dropping
/// `type`), a raw `&` would inject an extra parameter, and a raw `%`
/// would double-decode on the receiving side. Encoding on bytes is
/// correct for UTF-8 (multi-byte sequences become `%XX%XX…`).
fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A single cross-app DNS query anchor for `name` with the given record
/// type `rtype` (e.g. `A` / `AAAA`), linking to the sibling DNS Explorer
/// at `../dns-explorer?name={name}&type={rtype}`.
///
/// The name is percent-encoded for the query component and the href is
/// HTML-escaped (including quotes), so a hostile RDAP `ldhName` can
/// neither smuggle a query metacharacter nor break out of the attribute;
/// the `title`/`aria-label` keep the raw (HTML-escaped) name. An empty
/// `name` renders nothing.
pub(crate) fn dns_query_anchor(name: &str, rtype: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let enc = percent_encode_query(name);
    let href = escape_attr(&format!("../dns-explorer?name={enc}&type={rtype}"));
    let label = escape_attr(&format!("Query {rtype} records for {name}"));
    format!(
        "<a class=\"ns_query_link\" href=\"{href}\" title=\"{label}\" aria-label=\"{label}\">{rtype}</a>"
    )
}

/// The two cross-app DNS A/AAAA query anchors for `name`, WITHOUT the
/// surrounding `ns_query_suffix` span, magnifier, or parentheses — for
/// embedding inside another parenthesis.
///
/// Encoding mirrors [`dns_query_anchor`]. An empty `name` renders nothing.
pub(crate) fn dns_a_aaaa_anchors(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    format!(
        "{} {}",
        dns_query_anchor(name, "A"),
        dns_query_anchor(name, "AAAA")
    )
}

/// Renders the `(⌕ A AAAA)` cross-app DNS query suffix for a host name,
/// linking to the sibling DNS Explorer mounted at `../dns-explorer`.
///
/// Mirrors the DNS explorer's own `(⌕ A AAAA)` treatment (and reuses its
/// shared `ns_query_*` styles), but the links navigate cross-app rather
/// than running an in-page lookup: each is a plain anchor to
/// `../dns-explorer?name={name}&type=A` / `&type=AAAA`, which the DNS
/// Explorer reads on load and queries. The magnifier is decorative
/// (`aria-hidden`); the `A`/`AAAA` labels carry the action color and
/// underline on hover. Same-tab navigation, so a Ctrl/Cmd/middle-click
/// opens the query in a new tab.
///
/// The host name is percent-encoded for the query component (see
/// [`percent_encode_query`]) and the href is then HTML-escaped (including
/// quotes), so a hostile RDAP `ldhName` can neither smuggle a query
/// metacharacter nor break out of the attribute. The `title`/`aria-label`
/// keep the raw (HTML-escaped) name so tooltips stay human-readable. An
/// empty `name` renders nothing.
pub(crate) fn dns_query_suffix_html(name: &str) -> String {
    let anchors = dns_a_aaaa_anchors(name);
    if anchors.is_empty() {
        return String::new();
    }
    format!(
        "<span class=\"ns_query_suffix\">(<span class=\"ns_query_glyph\" aria-hidden=\"true\">\u{2315}</span> {anchors})</span>"
    )
}

/// Renders a single cross-app DNS reverse-query (`PTR`) link for a bare IP
/// address, linking to the sibling DNS Explorer mounted at
/// `../dns-explorer` and running a PTR query against the address's
/// reverse-DNS name.
///
/// The address is parsed as a [`std::net::IpAddr`] first: a value that is
/// not a bare IP (a CIDR prefix, a host name, or empty) renders as
/// nothing, so callers can gate the `PTR` link purely on this function's
/// output. The reverse name is computed by [`ip_to_reverse_dns`] (the same
/// helper the DNS Explorer uses), so the link target is the canonical
/// `*.in-addr.arpa` / `*.ip6.arpa` form rather than a raw IP. An
/// IPv4-mapped IPv6 address (`::ffff:1.2.3.4`) follows the same
/// nibble-reversed `ip6.arpa` convention as the DNS Explorer's own
/// reverse links, rather than being folded back into `in-addr.arpa`.
///
/// The reverse name is percent-encoded for the query component (see
/// [`percent_encode_query`]) and the href is then HTML-escaped, mirroring
/// [`dns_query_suffix_html`]. The `title`/`aria-label` keep the raw
/// address so tooltips stay human-readable.
pub(crate) fn ptr_query_link_html(ip: &str) -> String {
    // Trim before parsing so a stray-padded value still yields a link,
    // matching the DNS Explorer's `ip_to_reverse_dns` export.
    let Ok(addr) = ip.trim().parse::<IpAddr>() else {
        return String::new();
    };
    let reverse = ip_to_reverse_dns(&addr);
    let enc = percent_encode_query(&reverse);
    let href = escape_attr(&format!("../dns-explorer?name={enc}&type=PTR"));
    let label = escape_attr(&format!("Query PTR for {}", ip.trim()));
    format!(
        "<a class=\"ns_query_link\" href=\"{href}\" title=\"{label}\" aria-label=\"{label}\">PTR</a>"
    )
}

/// Renders a single in-page RDNS query link for a bare IP address.
///
/// The link sets the explorer query to `rdns:<ip>` and the query type to
/// `auto`, matching the prefixed example syntax already shown in the
/// RDAP Explorer help panel. The address is parsed as a [`std::net::IpAddr`]
/// first: a value that is not a bare IP (a CIDR prefix, a host name, or
/// empty) renders as nothing, so callers can gate the `RDNS` link purely
/// on this function's output.
///
/// The query uses the canonical `IpAddr` display form so non-canonical input
/// (for example, uppercase IPv6 text) does not leak into the query box or
/// query history. The tooltip keeps the trimmed input value for user-facing
/// fidelity. The title is HTML-escaped by [`lookup_action_titled`], and the
/// query/type strings are escaped for the single-quoted-JS-string-in-a-
/// double-quoted-HTML-attribute context.
pub(crate) fn rdns_query_link_html(ip: &str) -> String {
    let trimmed = ip.trim();
    let Ok(addr) = trimmed.parse::<IpAddr>() else {
        return String::new();
    };
    let query = format!("rdns:{addr}");
    let title = format!("Query RDNS for {trimmed}");
    lookup_action_titled(&query, "auto", "RDNS", &title)
}

/// True when `value` is something the ASN-IP Mapper can resolve: a bare IP
/// address, a CIDR block, or a plain AS number.
///
/// The gate keeps a non-mappable RDAP value (a host name, a malformed
/// prefix, an out-of-range ASN) from producing a dead cross-app link.
/// A bare IPv4 carries neither `/` nor `:`, so the address and ASN forms
/// are tried independently rather than branched on a separator.
fn is_mappable(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    if v.contains('/') {
        return v.parse::<IpNet>().is_ok();
    }
    if v.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Plain ASCII digits in canonical form (no leading zero, no sign).
    // Rust's `u32::from_str` accepts a leading `+` and leading zeros, and
    // the gate deliberately does not: every renderer passes
    // `u32::to_string()` output, so nothing real is lost, and the gate
    // cannot silently start emitting dead links if the mapper's own parser
    // ever gets stricter than the `parse::<u32>()` it uses today.
    let digits = v.bytes().all(|b| b.is_ascii_digit());
    let canonical = v == "0" || !v.starts_with('0');
    digits && canonical && v.parse::<u32>().is_ok()
}

/// A single cross-app ASN-IP Mapper (`AIM`) link for an IP address, CIDR
/// block, or ASN, linking to the sibling ASN-IP Mapper mounted at
/// `../asn-ip-mapper` and resolving the value's owning organization.
///
/// Mirrors [`ptr_query_link_html`]: the value is gated on [`is_mappable`],
/// so a value the mapper could not resolve renders as nothing and callers
/// can gate purely on this function's output. The relative base follows the
/// gateway's sibling-mount topology with no configuration, exactly as the
/// `../dns-explorer` links do.
///
/// The value is percent-encoded for the query component (see
/// [`percent_encode_query`]) and the href is then HTML-escaped, so a
/// hostile RDAP value can neither smuggle a query metacharacter nor break
/// out of the attribute. The `title`/`aria-label` keep the raw (HTML-escaped)
/// value so tooltips stay human-readable.
///
/// Unlike [`rdns_query_link_html`], which canonicalizes a non-canonical
/// IPv6 so the odd form never reaches the query box or history, this link
/// carries the value verbatim: it should match the cell the user is
/// looking at. The mapper parses either form.
fn aim_query_link(value: &str) -> String {
    if !is_mappable(value) {
        return String::new();
    }
    // Trim so stray padding never reaches the query or the history entry on
    // the receiving side (matching `ptr_query_link_html`).
    let value = value.trim();
    let enc = percent_encode_query(value);
    let href = escape_attr(&format!("../asn-ip-mapper?query={enc}"));
    let label = escape_attr(&format!("Map {value} to its holder in the ASN-IP Mapper"));
    format!(
        "<a class=\"ns_query_link\" href=\"{href}\" title=\"{label}\" aria-label=\"{label}\">AIM</a>"
    )
}

/// True when `value` is something the Geofeeds app can query: a bare IP
/// address or a CIDR block (an ASN is not a geofeed resource).
fn is_geofeed_queryable(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    if v.contains('/') {
        return v.parse::<IpNet>().is_ok();
    }
    v.parse::<IpAddr>().is_ok()
}

/// A single cross-app Geofeeds (`GEO`) link for an IP address or CIDR
/// block, linking to the sibling Geofeeds app mounted at `../geofeeds`
/// and looking up the geofeed entries covering the value.
///
/// Mirrors [`aim_query_link`]: the value is gated on
/// [`is_geofeed_queryable`], so a value the Geofeeds app could not query
/// (an ASN, a host name, a malformed prefix) renders as nothing and
/// callers can gate purely on this function's output. The relative base
/// follows the gateway's sibling-mount topology with no configuration,
/// exactly as the `../asn-ip-mapper` links do.
///
/// The value is percent-encoded for the query component (see
/// [`percent_encode_query`]) and the href is then HTML-escaped, so a
/// hostile RDAP value can neither smuggle a query metacharacter nor break
/// out of the attribute. The `title`/`aria-label` keep the raw
/// (HTML-escaped) value so tooltips stay human-readable. Like
/// [`aim_query_link`], the value is carried verbatim (trimmed) rather than
/// canonicalized: it should match the cell the user is looking at.
fn geofeed_query_link(value: &str) -> String {
    if !is_geofeed_queryable(value) {
        return String::new();
    }
    let value = value.trim();
    let enc = percent_encode_query(value);
    let href = escape_attr(&format!("../geofeeds?query={enc}"));
    let label = escape_attr(&format!("Look up geofeed for {value} in the Geofeeds app"));
    format!(
        "<a class=\"ns_query_link\" href=\"{href}\" title=\"{label}\" aria-label=\"{label}\">GEO</a>"
    )
}

/// Adds a "Unicode Name" row only when it differs from the LDH name.
pub(crate) fn push_unicode(rows: &mut Vec<String>, unicode: Option<&str>, ldh: Option<&str>) {
    if let Some(u) = unicode {
        if u.is_empty() || Some(u) == ldh {
            return;
        }
        rows.push(row("Unicode Name", &mono(u)));
    }
}

/// Escapes an optional deref-to-str value into a plain string.
pub(crate) fn str_opt<T>(o: Option<&T>) -> String
where
    T: std::ops::Deref<Target = str>,
{
    o.map(|s| escape(s)).unwrap_or_default()
}

/// Escapes HTML-significant characters.
pub(crate) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_links_carry_hover_tooltips() {
        // GIVEN the four scope links for a value
        let html = scope_links("192.0.2.1", "ip_v4_addr");

        // THEN each scope icon link carries its descriptive tooltip
        assert!(html.contains("title=\"Top\""), "{html}");
        assert!(html.contains("title=\"Up\""), "{html}");
        assert!(html.contains("title=\"Down\""), "{html}");
        assert!(html.contains("title=\"Bottom\""), "{html}");
    }

    #[test]
    fn lookup_action_titled_escapes_the_title_attribute() {
        // GIVEN a title containing a double quote
        let html = lookup_action_titled("v", "ip_v4_addr_top", "x", "a\"b");

        // WHEN/THEN the title attribute cannot be broken out of
        assert!(html.contains("title=\"a&quot;b\""), "{html}");
        assert!(!html.contains("title=\"a\"b"), "{html}");
    }

    #[test]
    fn lookup_action_escapes_double_quotes_in_value() {
        // GIVEN a hostile value trying to break out of the click attribute
        let evil = r#"1.2.3.4" autofocus x-on:mouseover="alert(1)" x-foo="#;

        // WHEN rendered
        let html = lookup_action(evil, "ip_v4_addr", "x");

        // THEN no raw double quote survives and the injected directive is inert
        assert!(html.contains("&quot;"), "{html}");
        assert!(!html.contains("mouseover=\"alert"), "{html}");
    }

    #[test]
    fn lookup_action_escapes_single_quotes_in_value() {
        // GIVEN a value trying to break out of the single-quoted JS string
        let evil = "a'; alert(1); //";

        // WHEN rendered
        let html = lookup_action(evil, "ip_v4_addr", "x");

        // THEN the quote is JS-escaped so the string literal stays intact
        assert!(html.contains(r"query = 'a\'"), "{html}");
    }

    #[test]
    fn lookup_action_escapes_query_type_too() {
        // GIVEN a hostile query type (defense in depth; callers pass static codes)
        let html = lookup_action("1.2.3.4", "bad\"type", "x");

        // WHEN/THEN the quote cannot break the attribute
        assert!(!html.contains("bad\"type"), "{html}");
    }

    #[test]
    fn plain_values_pass_through_unchanged() {
        // GIVEN an ordinary address and code
        let html = lookup_action("192.0.2.1", "ip_v4_addr", "d");

        // WHEN/THEN the action string is exactly as expected
        assert!(
            html.contains("query = '192.0.2.1'; queryType = 'ip_v4_addr'; lookup()"),
            "{html}"
        );
    }

    #[test]
    fn copy_button_renders_both_icons_and_clipboard_write() {
        // GIVEN an ordinary value
        let html = copy_button("a@b.com");

        // WHEN/THEN it has the button, both icons with their x-show
        // toggles, the clipboard write, and the 1s revert timer
        assert!(html.contains("class=\"copy_btn\""), "{html}");
        assert!(
            html.contains("class=\"copy-icon\" x-show=\"!copied\""),
            "{html}"
        );
        assert!(
            html.contains("class=\"check-icon\" x-show=\"copied\""),
            "{html}"
        );
        assert!(html.contains("copyToClipboard('a@b.com')"), "{html}");
        assert!(
            html.contains("setTimeout(() => copied = false, 2000)"),
            "{html}"
        );
    }

    #[test]
    fn copy_button_escapes_hostile_value() {
        // GIVEN a value trying to break out of the JS string
        let html = copy_button("a'; alert(1); //");

        // WHEN/THEN the quote is JS-escaped
        assert!(html.contains(r"copyToClipboard('a\'"), "{html}");
    }

    #[test]
    fn copy_button_empty_renders_nothing() {
        // GIVEN an empty value
        // WHEN/THEN no button is rendered
        assert_eq!(copy_button(""), "");
    }

    #[test]
    fn empty_address_renders_plain_text_without_links() {
        // GIVEN an empty address value
        let html = addr_with_scopes("", "ip_v4_addr");

        // WHEN/THEN it renders as plain mono text with no lookup action
        assert_eq!(html, "<span class=\"mono_text\"></span>");
        assert!(!html.contains("lookup()"), "{html}");
    }

    #[test]
    fn dns_query_suffix_renders_a_and_aaaa_cross_app_links() {
        // GIVEN a host name
        let html = dns_query_suffix_html("ns1.example.com");

        // THEN it carries the shared suffix/glyph and both cross-app links
        assert!(html.contains("class=\"ns_query_suffix\""), "{html}");
        assert!(html.contains("class=\"ns_query_glyph\""), "{html}");
        assert!(html.contains("\u{2315}"), "missing magnifier glyph: {html}");
        assert!(
            html.contains("href=\"../dns-explorer?name=ns1.example.com&amp;type=A\""),
            "missing A link: {html}"
        );
        assert!(
            html.contains("href=\"../dns-explorer?name=ns1.example.com&amp;type=AAAA\""),
            "missing AAAA link: {html}"
        );
        assert_eq!(html.matches("class=\"ns_query_link\"").count(), 2, "{html}");
    }

    #[test]
    fn dns_query_suffix_empty_renders_nothing() {
        // GIVEN an empty name
        // WHEN/THEN no suffix markup is produced
        assert_eq!(dns_query_suffix_html(""), "");
    }

    #[test]
    fn dns_a_aaaa_anchors_renders_two_links_without_wrapping_span() {
        // GIVEN a host name
        let html = dns_a_aaaa_anchors("ns1.example.com");

        // THEN it is the two anchors only — no ns_query_suffix span,
        // no magnifier glyph, no parentheses
        assert_eq!(html.matches("class=\"ns_query_link\"").count(), 2, "{html}");
        assert!(
            html.contains("href=\"../dns-explorer?name=ns1.example.com&amp;type=A\""),
            "{html}"
        );
        assert!(
            html.contains("href=\"../dns-explorer?name=ns1.example.com&amp;type=AAAA\""),
            "{html}"
        );
        assert!(!html.contains("ns_query_suffix"), "{html}");
        assert!(!html.contains("\u{2315}"), "{html}");
        assert!(!html.contains('('), "no paren: {html}");
    }

    #[test]
    fn dns_a_aaaa_anchors_empty_renders_nothing() {
        // GIVEN an empty name
        // WHEN/THEN no anchors are produced
        assert_eq!(dns_a_aaaa_anchors(""), "");
    }

    #[test]
    fn lookup_with_scopes_extra_appends_extra_inside_the_paren() {
        // GIVEN a value with extra trailing cross-app links
        let html = lookup_with_scopes_extra("2.0.192.in-addr.arpa", "rdns_ipv4", "d", "EXTRA");

        // THEN the extra sits inside the single parenthesis, after the
        // scope icons and before the closing paren
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
        assert!(
            html.contains(" EXTRA)"),
            "extra should sit before ')': {html}"
        );
        // and it is one paren, not two
        assert!(
            !html.contains(") ("),
            "should be one combined paren: {html}"
        );
    }

    #[test]
    fn lookup_with_scopes_extra_empty_extra_has_no_trailing_space() {
        // GIVEN no extra cross-app links
        // WHEN/THEN the paren closes right after the scope icons, with no
        // dangling separator
        let html = lookup_with_scopes_extra("2.0.192.in-addr.arpa", "rdns_ipv4", "d", "");

        assert!(html.ends_with(")"), "{html}");
        assert!(!html.contains(" )"), "trailing space before ')': {html}");
    }

    #[test]
    fn dns_query_suffix_escapes_hostile_name_in_href_and_label() {
        // GIVEN a name carrying attribute- and query-breaking characters
        let html = dns_query_suffix_html("a\"b&c#d");

        // THEN the quote is HTML-escaped and the query metacharacters
        // (`&`, `#`) are percent-encoded in the href, so neither can
        // break the attribute nor smuggle a parameter/fragment.
        assert!(
            html.contains("name=a%22b%26c%23d&amp;type=A"),
            "href not safely encoded: {html}"
        );
        assert!(
            html.contains("name=a%22b%26c%23d&amp;type=AAAA"),
            "href not safely encoded: {html}"
        );
        // no raw quote survives in the href (the `#` is percent-encoded
        // there; the title/aria-label keep the raw name by design)
        assert!(!html.contains("href=\"a\"b"), "raw quote leaked: {html}");
        assert!(html.contains("%23"), "hash not percent-encoded: {html}");
    }

    #[test]
    fn dns_query_suffix_percent_encodes_percent_to_avoid_double_decode() {
        // GIVEN a name that is itself a percent-escape
        let html = dns_query_suffix_html("%41");

        // THEN the `%` is encoded to `%25` so the receiver decodes it
        // back to the literal `%41`, not to `A`.
        assert!(html.contains("name=%2541&amp;type=A"), "{html}");
    }

    #[test]
    fn ptr_query_link_renders_v4_reverse_arpa_link() {
        // GIVEN a bare IPv4 address
        let html = ptr_query_link_html("192.0.2.1");

        // THEN it is a single PTR query link to the reverse-arpa name
        assert!(html.contains("class=\"ns_query_link\""), "{html}");
        assert!(html.contains(">PTR</a>"), "missing PTR label: {html}");
        assert!(
            html.contains("href=\"../dns-explorer?name=1.2.0.192.in-addr.arpa&amp;type=PTR\""),
            "missing/incorrect PTR href: {html}"
        );
        assert_eq!(html.matches("class=\"ns_query_link\"").count(), 1, "{html}");
    }

    #[test]
    fn ptr_query_link_renders_v6_reverse_arpa_link() {
        // GIVEN a bare IPv6 address
        let html = ptr_query_link_html("2001:db8::1");

        // THEN it targets the nibble-reversed ip6.arpa name with type=PTR
        assert!(html.contains("ip6.arpa&amp;type=PTR"), "{html}");
        assert!(html.contains(">PTR</a>"), "{html}");
    }

    #[test]
    fn ptr_query_link_non_ip_renders_nothing() {
        // GIVEN values that are not bare IPs (a CIDR, a host name, empty)
        // WHEN/THEN none of them produce a PTR link
        assert_eq!(ptr_query_link_html("192.0.2.0/24"), "");
        assert_eq!(ptr_query_link_html("2001:db8::/32"), "");
        assert_eq!(ptr_query_link_html("example.com"), "");
        assert_eq!(ptr_query_link_html(""), "");
    }

    #[test]
    fn rdns_query_link_renders_v4_auto_query() {
        // GIVEN a bare IPv4 address
        let html = rdns_query_link_html("192.0.2.1");

        // THEN it is an in-page RDNS query with the rdns: prefix and auto type
        assert!(
            html.contains("query = 'rdns:192.0.2.1'; queryType = 'auto'; lookup()"),
            "{html}"
        );
        assert!(html.contains(">RDNS</span>"), "missing RDNS label: {html}");
        assert!(
            html.contains("title=\"Query RDNS for 192.0.2.1\""),
            "missing RDNS tooltip: {html}"
        );
    }

    #[test]
    fn rdns_query_link_renders_v6_auto_query() {
        // GIVEN a bare IPv6 address
        let html = rdns_query_link_html("2001:db8::1");

        // THEN it preserves the IPv6 text inside the rdns: query
        assert!(
            html.contains("query = 'rdns:2001:db8::1'; queryType = 'auto'; lookup()"),
            "{html}"
        );
        assert!(html.contains(">RDNS</span>"), "missing RDNS label: {html}");
    }

    #[test]
    fn rdns_query_link_canonicalizes_non_canonical_ipv6() {
        // GIVEN a non-canonical IPv6 address with leading zeros and uppercase hex
        let html = rdns_query_link_html("2001:0DB8::0001");

        // THEN the query uses the canonical lowercase display form
        assert!(
            html.contains("query = 'rdns:2001:db8::1'; queryType = 'auto'; lookup()"),
            "{html}"
        );
        // while the tooltip keeps the trimmed input value
        assert!(
            html.contains("title=\"Query RDNS for 2001:0DB8::0001\""),
            "{html}"
        );
    }

    #[test]
    fn rdns_query_link_renders_v4_mapped_v6() {
        // GIVEN an IPv4-mapped IPv6 address
        let html = rdns_query_link_html("::ffff:1.2.3.4");

        // THEN it renders the rdns: query for the mapped IPv6 form
        assert!(
            html.contains("query = 'rdns:::ffff:1.2.3.4'; queryType = 'auto'; lookup()"),
            "{html}"
        );
        assert!(html.contains(">RDNS</span>"), "missing RDNS label: {html}");
    }

    #[test]
    fn rdns_query_link_trims_whitespace_before_query() {
        // GIVEN a bare IPv4 address with surrounding whitespace
        let html = rdns_query_link_html("  192.0.2.1  ");

        // THEN the query uses the trimmed address only
        assert!(
            html.contains("query = 'rdns:192.0.2.1'; queryType = 'auto'; lookup()"),
            "{html}"
        );
        assert!(!html.contains("rdns:  192"), "whitespace leaked: {html}");
    }

    #[test]
    fn rdns_query_link_non_ip_renders_nothing() {
        // GIVEN values that are not bare IPs (a CIDR, a host name, empty)
        // WHEN/THEN none of them produce an RDNS link
        assert_eq!(rdns_query_link_html("192.0.2.0/24"), "");
        assert_eq!(rdns_query_link_html("2001:db8::/32"), "");
        assert_eq!(rdns_query_link_html("example.com"), "");
        assert_eq!(rdns_query_link_html(""), "");
    }

    #[test]
    fn addr_with_scopes_appends_ptr_after_icons_for_bare_address() {
        // GIVEN a bare IPv4 address cell
        let html = addr_with_scopes("192.0.2.1", "ip_v4_addr");

        // THEN the PTR link is present and sits AFTER the top scope icon
        assert!(html.contains("type=PTR"), "missing PTR link: {html}");
        let icon = html.find("rdap-icon rdap-top").expect("top icon: {html}");
        let ptr = html.find(">PTR</a>").expect("PTR link: {html}");
        assert!(icon < ptr, "PTR should trail the scope icons: {html}");
    }

    #[test]
    fn addr_with_scopes_appends_rdns_after_ptr_for_bare_address() {
        // GIVEN a bare IPv4 address cell
        let html = addr_with_scopes("192.0.2.1", "ip_v4_addr");

        // THEN the RDNS link is present and sits AFTER the PTR link
        assert!(
            html.contains("query = 'rdns:192.0.2.1'; queryType = 'auto'; lookup()"),
            "missing RDNS link: {html}"
        );
        let ptr = html.find(">PTR</a>").expect("PTR link: {html}");
        let rdns = html.find(">RDNS</span>").expect("RDNS link: {html}");
        assert!(ptr < rdns, "RDNS should trail PTR: {html}");
    }

    #[test]
    fn addr_with_scopes_omits_ptr_for_cidr() {
        // GIVEN a CIDR prefix cell
        let html = addr_with_scopes("192.0.2.0/24", "ip_v4_cidr");

        // THEN no PTR link is emitted (reverse query on a prefix is meaningless)
        assert!(
            !html.contains("type=PTR"),
            "CIDR should have no PTR: {html}"
        );
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
    }

    #[test]
    fn addr_with_scopes_omits_rdns_for_cidr() {
        // GIVEN a CIDR prefix cell
        let html = addr_with_scopes("192.0.2.0/24", "ip_v4_cidr");

        // THEN no RDNS link is emitted either
        assert!(
            !html.contains(">RDNS</span>"),
            "CIDR should have no RDNS: {html}"
        );
        assert!(
            !html.contains("query = 'rdns:"),
            "CIDR should have no rdns query: {html}"
        );
    }

    #[test]
    fn addr_with_scopes_no_extra_path_matches_plain_scopes() {
        // GIVEN values that get no cross-app extras at all: a host name
        // under an `_addr` code that fails to parse as an IP, and the
        // empty value. (CIDRs are NOT here — they carry the AIM link.)
        let cases = [("example.com", "ip_v4_addr"), ("", "ip_v6_addr")];

        // WHEN/THEN the no-extra render is byte-identical to the plain
        // scopes treatment (defense-in-depth: a mismatched code/value
        // falls back to the plain path).
        for (v, c) in cases {
            assert_eq!(
                addr_with_scopes(v, c),
                lookup_with_scopes_extra(v, c, &mono(v), ""),
                "no-extra path diverged for {v:?} / {c}"
            );
        }
    }

    #[test]
    fn addr_with_scopes_cidr_gets_aim_inside_the_paren() {
        // GIVEN a CIDR prefix cell
        let html = addr_with_scopes("192.0.2.0/24", "ip_v4_cidr");

        // THEN it carries the cross-app AIM link, inside the single paren
        assert!(html.contains(">AIM</a>"), "missing AIM: {html}");
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.0%2F24\""),
            "missing/incorrect AIM href: {html}"
        );
        assert!(
            !html.contains(") ("),
            "should be one combined paren: {html}"
        );
    }

    #[test]
    fn addr_with_scopes_appends_aim_after_rdns_for_bare_address() {
        // GIVEN a bare IPv4 address cell
        let html = addr_with_scopes("192.0.2.1", "ip_v4_addr");

        // THEN AIM is present and trails the RDNS link (which trails PTR)
        assert!(html.contains(">AIM</a>"), "missing AIM: {html}");
        let rdns = html.find(">RDNS</span>").expect("RDNS link: {html}");
        let aim = html.find(">AIM</a>").expect("AIM link: {html}");
        assert!(rdns < aim, "AIM should trail RDNS: {html}");
    }

    #[test]
    fn percent_encode_query_leaves_unreserved_and_encodes_the_rest() {
        // GIVEN a mix of unreserved and reserved characters
        let enc = percent_encode_query("aZ9-._~ &+=#%");

        // WHEN/THEN unreserved pass through, the rest are percent-encoded
        assert_eq!(enc, "aZ9-._~%20%26%2B%3D%23%25");
    }

    #[test]
    fn aim_query_link_renders_v4_address_link() {
        // GIVEN a bare IPv4 address
        let html = aim_query_link("192.0.2.1");

        // THEN it is a single cross-app AIM link to the sibling mapper
        assert!(html.contains("class=\"ns_query_link\""), "{html}");
        assert!(html.contains(">AIM</a>"), "missing AIM label: {html}");
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.1\""),
            "missing/incorrect AIM href: {html}"
        );
        assert_eq!(html.matches("class=\"ns_query_link\"").count(), 1, "{html}");
    }

    #[test]
    fn aim_query_link_renders_v6_address_link() {
        // GIVEN a bare IPv6 address
        let html = aim_query_link("2001:db8::1");

        // THEN the address is percent-encoded for the query component (the
        // mapper's URLSearchParams decodes `%3A` back to `:`)
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=2001%3Adb8%3A%3A1\""),
            "{html}"
        );
    }

    #[test]
    fn aim_query_link_percent_encodes_the_cidr_slash() {
        // GIVEN a CIDR block
        let html = aim_query_link("192.0.2.0/24");

        // THEN the `/` is percent-encoded for the query component (the
        // mapper's URLSearchParams decodes it back)
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.0%2F24\""),
            "{html}"
        );
    }

    #[test]
    fn aim_query_link_renders_bare_asn_link() {
        // GIVEN a bare AS number
        let html = aim_query_link("15169");

        // THEN it links the bare number (the mapper accepts an `AS` prefix
        // too, but the canonical link form is bare)
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=15169\""),
            "{html}"
        );
    }

    #[test]
    fn aim_query_link_carries_a_human_readable_label() {
        // GIVEN a mappable value
        let html = aim_query_link("192.0.2.1");

        // THEN both the tooltip and the aria-label name the target app
        assert!(
            html.contains("title=\"Map 192.0.2.1 to its holder in the ASN-IP Mapper\""),
            "{html}"
        );
        assert!(
            html.contains("aria-label=\"Map 192.0.2.1 to its holder in the ASN-IP Mapper\""),
            "{html}"
        );
    }

    #[test]
    fn aim_query_link_trims_padding_before_the_query() {
        // GIVEN a padded value
        let html = aim_query_link("  192.0.2.1  ");

        // THEN the query carries the trimmed address only
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.1\""),
            "{html}"
        );
        assert!(!html.contains("%20"), "padding leaked: {html}");
    }

    #[test]
    fn aim_query_link_non_mappable_renders_nothing() {
        // GIVEN values the mapper could not resolve: a host name, empty, an
        // `AS`-prefixed number (callers pass bare), a malformed prefix, an
        // out-of-range ASN, and an attribute-injection attempt
        for v in [
            "example.com",
            "",
            "AS15169",
            "192.0.2.0/99",
            "99999999999",
            "1.2.3.4\" onmouseover=\"alert(1)",
        ] {
            assert_eq!(aim_query_link(v), "", "should render nothing for {v:?}");
        }
    }

    #[test]
    fn geofeed_query_link_renders_v4_address_link() {
        // GIVEN a bare IPv4 address
        let html = geofeed_query_link("192.0.2.1");

        // THEN it is a single cross-app GEO link to the sibling Geofeeds app
        assert!(html.contains("class=\"ns_query_link\""), "{html}");
        assert!(html.contains(">GEO</a>"), "missing GEO label: {html}");
        assert!(
            html.contains("href=\"../geofeeds?query=192.0.2.1\""),
            "missing/incorrect GEO href: {html}"
        );
        assert_eq!(html.matches("class=\"ns_query_link\"").count(), 1, "{html}");
    }

    #[test]
    fn geofeed_query_link_renders_v6_address_link() {
        // GIVEN a bare IPv6 address
        let html = geofeed_query_link("2001:db8::1");

        // THEN the address is percent-encoded for the query component
        assert!(
            html.contains("href=\"../geofeeds?query=2001%3Adb8%3A%3A1\""),
            "{html}"
        );
    }

    #[test]
    fn geofeed_query_link_percent_encodes_the_cidr_slash() {
        // GIVEN a CIDR block
        let html = geofeed_query_link("192.0.2.0/24");

        // THEN the `/` is percent-encoded for the query component
        assert!(
            html.contains("href=\"../geofeeds?query=192.0.2.0%2F24\""),
            "{html}"
        );
    }

    #[test]
    fn geofeed_query_link_carries_a_human_readable_label() {
        // GIVEN a geofeed-queryable value
        let html = geofeed_query_link("192.0.2.1");

        // THEN both the tooltip and the aria-label name the target app
        assert!(
            html.contains("title=\"Look up geofeed for 192.0.2.1 in the Geofeeds app\""),
            "{html}"
        );
        assert!(
            html.contains("aria-label=\"Look up geofeed for 192.0.2.1 in the Geofeeds app\""),
            "{html}"
        );
    }

    #[test]
    fn geofeed_query_link_trims_padding_before_the_query() {
        // GIVEN a padded value
        let html = geofeed_query_link("  192.0.2.1  ");

        // THEN the query carries the trimmed address only
        assert!(
            html.contains("href=\"../geofeeds?query=192.0.2.1\""),
            "{html}"
        );
        assert!(!html.contains("%20"), "padding leaked: {html}");
    }

    #[test]
    fn geofeed_query_link_non_queryable_renders_nothing() {
        // GIVEN values the Geofeeds app could not query: a host name,
        // empty, a bare ASN, a malformed prefix, and an
        // attribute-injection attempt
        for v in [
            "example.com",
            "",
            "15169",
            "192.0.2.0/99",
            "1.2.3.4\" onmouseover=\"alert(1)",
        ] {
            assert_eq!(geofeed_query_link(v), "", "should render nothing for {v:?}");
        }
    }

    #[test]
    fn addr_with_scopes_appends_geo_after_aim_for_bare_address() {
        // GIVEN a bare IPv4 address cell
        let html = addr_with_scopes("192.0.2.1", "ip_v4_addr");

        // THEN GEO is present and trails the AIM link inside the same paren
        assert!(html.contains(">GEO</a>"), "missing GEO: {html}");
        assert!(
            html.contains("href=\"../geofeeds?query=192.0.2.1\""),
            "missing/incorrect GEO href: {html}"
        );
        let aim = html.find(">AIM</a>").expect("AIM link: {html}");
        let geo = html.find(">GEO</a>").expect("GEO link: {html}");
        assert!(aim < geo, "GEO should trail AIM: {html}");
        assert!(
            !html.contains(") ("),
            "should be one combined paren: {html}"
        );
    }

    #[test]
    fn addr_with_scopes_cidr_gets_geo_inside_the_paren() {
        // GIVEN a CIDR prefix cell
        let html = addr_with_scopes("192.0.2.0/24", "ip_v4_cidr");

        // THEN it carries the cross-app GEO link, inside the single paren
        assert!(html.contains(">GEO</a>"), "missing GEO: {html}");
        assert!(
            html.contains("href=\"../geofeeds?query=192.0.2.0%2F24\""),
            "missing/incorrect GEO href: {html}"
        );
        assert!(!html.contains(") ("), "should be one paren: {html}");
    }

    #[test]
    fn asn_with_scopes_gets_no_geo() {
        // GIVEN an ASN cell
        let html = asn_with_scopes("15169", "AS15169");

        // THEN it keeps the AIM link but carries no GEO (an ASN is not a
        // geofeed resource)
        assert!(html.contains(">AIM</a>"), "missing AIM: {html}");
        assert!(!html.contains(">GEO</a>"), "ASN should have no GEO: {html}");
    }

    #[test]
    fn is_mappable_accepts_every_mapper_input_shape() {
        // GIVEN each shape the ASN-IP Mapper's classifier accepts
        // WHEN tested
        // THEN all of them pass the gate
        assert!(is_mappable("192.0.2.1"));
        assert!(is_mappable("2001:db8::1"));
        assert!(is_mappable("192.0.2.0/24"));
        assert!(is_mappable("2001:db8::/32"));
        assert!(is_mappable("0"));
        assert!(is_mappable("4294967295"));
        // AND whitespace-padded input still passes (the gate trims)
        assert!(is_mappable("  192.0.2.1  "));

        // AND non-resources fail
        assert!(!is_mappable(""));
        assert!(!is_mappable("   "));
        assert!(!is_mappable("ns1.example.com"));
        assert!(!is_mappable("4294967296"));
    }

    #[test]
    fn is_mappable_rejects_non_digit_asn_forms() {
        // GIVEN ASN-shaped values that are not plain ASCII digits. Rust's
        // `u32::from_str` would accept the first two, but the gate does
        // not, so it can never emit a link that a stricter mapper parser
        // would later reject.
        // WHEN tested
        // THEN none of them pass the gate
        assert!(!is_mappable("+15169"));
        assert!(!is_mappable("007"));
        assert!(!is_mappable("-1"));
        assert!(!is_mappable("15_169"));
        assert!(!is_mappable("1.5"));

        // AND a plain digit string still passes
        assert!(is_mappable("15169"));
    }

    #[test]
    fn aim_query_link_renders_ipv4_mapped_ipv6() {
        // GIVEN an IPv4-mapped IPv6 address
        let html = aim_query_link("::ffff:1.2.3.4");

        // THEN it passes the gate and encodes the full mapped form
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=%3A%3Affff%3A1.2.3.4\""),
            "{html}"
        );
    }

    #[test]
    fn addr_with_scopes_cidr_under_addr_code_gets_aim_but_no_reverse_dns() {
        // GIVEN a CIDR passed under an `_addr` base code — a mismatched
        // pair the renderers should not produce, but must survive
        let html = addr_with_scopes("192.0.2.0/24", "ip_v4_addr");

        // THEN the reverse-DNS links stay gated off (the value is not a
        // bare IP) while AIM is still offered (the value is mappable)
        assert!(html.contains(">AIM</a>"), "missing AIM: {html}");
        assert!(!html.contains("type=PTR"), "should have no PTR: {html}");
        assert!(
            !html.contains(">RDNS</span>"),
            "should have no RDNS: {html}"
        );
    }

    #[test]
    fn asn_with_scopes_appends_aim_inside_the_paren() {
        // GIVEN a bare ASN with a display label
        let html = asn_with_scopes("15169", &mono("AS15169"));

        // THEN the cell is the lookup link plus one paren carrying the
        // scope icons and the trailing AIM link
        assert!(
            html.contains("query = '15169'; queryType = 'as_number'; lookup()"),
            "{html}"
        );
        assert!(html.contains(">AIM</a>"), "missing AIM: {html}");
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
        assert!(!html.contains(") ("), "should be one paren: {html}");
    }

    #[test]
    fn asn_with_scopes_non_mappable_matches_plain_scopes() {
        // GIVEN a value the mapper cannot resolve
        // WHEN/THEN the render falls back to the plain scopes treatment
        assert_eq!(
            asn_with_scopes("not-an-asn", &mono("not-an-asn")),
            lookup_with_scopes_extra("not-an-asn", "as_number", &mono("not-an-asn"), ""),
        );
    }
}
