use icann_rdap_common::prelude::Domain;

use super::common::{append_common, is_rdap_json, nameserver_list};
use super::html::{
    dns_query_anchor, dns_query_suffix_html, kv_table, lookup_with_scopes_extra, mono,
    push_unicode, render, row, section, title, with_copy,
};

/// The reverse-DNS base query code for a domain name, if it is one:
/// `rdns_ipv4` for `*.in-addr.arpa`, `rdns_ipv6` for `*.ip6.arpa`
/// (case-insensitive, tolerating a trailing root `.`). Appending
/// `_top`/`_up`/`_down`/`_bottom` yields the scoped reverse-delegation
/// variants.
fn rdns_base(name: &str) -> Option<&'static str> {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    if lower.ends_with("in-addr.arpa") {
        Some("rdns_ipv4")
    } else if lower.ends_with("ip6.arpa") {
        Some("rdns_ipv6")
    } else {
        None
    }
}

pub(crate) fn domain_html(domain: &Domain, authority: &str, anchor: &str) -> String {
    let oc = &domain.object_common;
    let mut summary = Vec::new();
    if let Some(name) = domain.ldh_name.as_deref() {
        // Reverse-DNS domains get the ⌕ scope links so the reverse
        // delegation hierarchy can be walked up/down from the name.
        // The copy button copies the canonical name (trailing root dot
        // stripped), matching the query value.
        let copied = name.trim_end_matches('.');
        let value = match rdns_base(name) {
            Some(base) => {
                // A trailing root dot is display-only; the query value
                // uses the canonical untrailing-dot form. The reverse name
                // gains a single cross-app DNS query link matching its
                // address family — A for in-addr.arpa (IPv4), AAAA for
                // ip6.arpa (IPv6) — folded into the same parenthesis as
                // the ⌕ scope links. The link targets the reverse name
                // itself.
                let dns = match base {
                    "rdns_ipv4" => dns_query_anchor(copied, "A"),
                    "rdns_ipv6" => dns_query_anchor(copied, "AAAA"),
                    _ => String::new(),
                };
                lookup_with_scopes_extra(copied, base, &mono(name), &dns)
            }
            // A forward domain gets the (⌕ A AAAA) cross-app DNS query
            // suffix so its address records can be looked up in the DNS
            // Explorer. The query value is the canonical (dot-stripped)
            // name; the display keeps the original.
            None => format!("{} {}", mono(name), dns_query_suffix_html(copied)),
        };
        summary.push(row("Name", &with_copy(value, copied)));
    }
    push_unicode(
        &mut summary,
        domain.unicode_name.as_deref(),
        domain.ldh_name.as_deref(),
    );
    if let Some(handle) = oc.handle.as_deref() {
        summary.push(row("Handle", &with_copy(mono(handle), handle)));
    }

    let mut parts = vec![
        title("Domain", domain.ldh_name.as_deref()),
        kv_table(&summary),
    ];
    if let Some(nameservers) = &domain.nameservers {
        parts.push(section("Nameservers", nameserver_list(nameservers, anchor)));
    }
    append_common(&mut parts, authority, oc, &domain.common, anchor);
    render(parts, anchor)
}

/// Extracts de-duplicated "related" referral URLs from a domain's links,
/// preferring each link's href and falling back to its value. Links that
/// declare a media type other than `application/rdap+json` are skipped;
/// links with no type are followed, as RDAP JSON is the implied type.
pub(crate) fn related_link_urls(domain: &Domain) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    if let Some(links) = &domain.object_common.links {
        for link in links.iter() {
            if !link.is_relation("related") {
                continue;
            }
            if let Some(media) = link.media_type.as_deref()
                && !is_rdap_json(Some(media))
            {
                continue;
            }
            let url = match (link.href.as_deref(), link.value.as_deref()) {
                (Some(href), _) if !href.is_empty() => href.to_string(),
                (_, Some(value)) if !value.is_empty() => value.to_string(),
                _ => continue,
            };
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_renders_summary_and_sections() {
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com",
            "status": ["clientHold", "active"],
            "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}],
            "nameservers": [{"objectClassName": "nameserver", "ldhName": "ns1.example.com"}]
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();
        let html = domain_html(&domain, "rdap.example", "");
        assert!(html.contains("data_title"), "{html}");
        assert!(html.contains("<td class=\"data_key\">Name</td>"), "{html}");
        assert!(html.contains("example.com"), "{html}");
        assert!(html.contains(">Status<"), "{html}");
        assert!(html.contains("Nameservers"), "{html}");
        // Status values are rendered as a sorted bullet list.
        let active_pos = html
            .find("<li>active</li>")
            .expect("active status bullet: {html}");
        let hold_pos = html
            .find("<li>clientHold</li>")
            .expect("clientHold status bullet: {html}");
        assert!(active_pos < hold_pos, "status should be sorted: {html}");
    }

    #[test]
    fn in_addr_arpa_domain_gets_rdns_ipv4_scope_links() {
        // GIVEN a reverse-DNS (IPv4) domain
        let json = r#"{
            "objectClassName": "domain",
            "handle": "2.0.192.in-addr.arpa",
            "ldhName": "2.0.192.in-addr.arpa"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the name carries the ⌕ group with rdns_ipv4 scope links
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
        for scope in ["top", "up", "down", "bottom"] {
            assert!(
                html.contains(&format!(
                    "query = '2.0.192.in-addr.arpa'; queryType = 'rdns_ipv4_{scope}'; lookup()"
                )),
                "missing {scope} scope link: {html}"
            );
        }
    }

    #[test]
    fn ip6_arpa_domain_gets_rdns_ipv6_scope_links() {
        // GIVEN a reverse-DNS (IPv6) domain
        let json = r#"{
            "objectClassName": "domain",
            "handle": "8.b.d.0.1.0.0.2.ip6.arpa",
            "ldhName": "8.b.d.0.1.0.0.2.ip6.arpa"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the name carries rdns_ipv6 scope links
        for scope in ["top", "up", "down", "bottom"] {
            assert!(
                html.contains(&format!(
                    "query = '8.b.d.0.1.0.0.2.ip6.arpa'; queryType = 'rdns_ipv6_{scope}'; lookup()"
                )),
                "missing {scope} scope link: {html}"
            );
        }
    }

    #[test]
    fn rdns_detection_is_case_insensitive() {
        // GIVEN an upper-case reverse-DNS name
        let json = r#"{
            "objectClassName": "domain",
            "handle": "X",
            "ldhName": "2.0.192.IN-ADDR.ARPA"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the scope links still use the rdns_ipv4 base
        assert!(html.contains("queryType = 'rdns_ipv4_top'"), "{html}");
    }

    #[test]
    fn trailing_dot_in_addr_arpa_is_detected_and_query_trimmed() {
        // GIVEN a reverse-DNS name with a trailing root period
        let json = r#"{
            "objectClassName": "domain",
            "handle": "1.192.in-addr.arpa",
            "ldhName": "1.192.in-addr.arpa."
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN scope links use the trimmed canonical query value
        for scope in ["top", "up", "down", "bottom"] {
            assert!(
                html.contains(&format!(
                    "query = '1.192.in-addr.arpa'; queryType = 'rdns_ipv4_{scope}'; lookup()"
                )),
                "missing {scope} scope link: {html}"
            );
        }
        // the trailing dot must not leak into any query value
        assert!(
            !html.contains("in-addr.arpa.'"),
            "trailing dot leaked into query: {html}"
        );
        // the display keeps the original name with the dot
        assert!(html.contains("1.192.in-addr.arpa."), "{html}");
    }

    #[test]
    fn trailing_dot_ip6_arpa_is_detected() {
        // GIVEN an IPv6 reverse name with a trailing root period
        let json = r#"{
            "objectClassName": "domain",
            "handle": "8.b.d.0.1.0.0.2.ip6.arpa",
            "ldhName": "8.b.d.0.1.0.0.2.ip6.arpa."
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN rdns_ipv6 scope links are present with the trimmed value
        assert!(
            html.contains(
                "query = '8.b.d.0.1.0.0.2.ip6.arpa'; queryType = 'rdns_ipv6_bottom'; lookup()"
            ),
            "{html}"
        );
        assert!(!html.contains("ip6.arpa.'"), "trailing dot leaked: {html}");
    }

    #[test]
    fn forward_domain_gets_no_rdns_scope_links() {
        // GIVEN an ordinary forward domain
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN no reverse-DNS scope links are added
        assert!(!html.contains("rdns_"), "{html}");
    }

    #[test]
    fn forward_domain_name_gets_dns_explorer_a_aaaa_links() {
        // GIVEN an ordinary forward domain
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the Name row carries the (⌕ A AAAA) cross-app DNS links
        assert!(html.contains("class=\"ns_query_suffix\""), "{html}");
        assert!(
            html.contains("href=\"../dns-explorer?name=example.com&amp;type=A\""),
            "missing A link: {html}"
        );
        assert!(
            html.contains("href=\"../dns-explorer?name=example.com&amp;type=AAAA\""),
            "missing AAAA link: {html}"
        );
    }

    #[test]
    fn forward_domain_trailing_dot_query_is_stripped() {
        // GIVEN a forward domain with a trailing root dot
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com."
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the DNS query value drops the trailing dot but display keeps it
        assert!(
            html.contains("href=\"../dns-explorer?name=example.com&amp;type=A\""),
            "trailing dot leaked into query: {html}"
        );
        assert!(
            !html.contains("example.com.&amp;type="),
            "trailing dot leaked into query: {html}"
        );
        assert!(
            html.contains("example.com."),
            "display lost the dot: {html}"
        );
    }

    #[test]
    fn reverse_ipv4_domain_gets_only_an_a_dns_link() {
        // GIVEN an IPv4 reverse-DNS domain (in-addr.arpa)
        let json = r#"{
            "objectClassName": "domain",
            "handle": "2.0.192.in-addr.arpa",
            "ldhName": "2.0.192.in-addr.arpa"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the name carries a single cross-app A link (NOT AAAA)
        // targeting the reverse name itself, alongside the rdns scope links
        assert!(
            html.contains("href=\"../dns-explorer?name=2.0.192.in-addr.arpa&amp;type=A\""),
            "missing A link: {html}"
        );
        assert!(
            !html.contains("type=AAAA"),
            "IPv4 reverse name should not get an AAAA link: {html}"
        );
        assert!(
            html.contains("queryType = 'rdns_ipv4_top'"),
            "scope links should remain: {html}"
        );
        // One combined parenthesis: the A link trails the scope icons and
        // is NOT split off into a second `(⌕ …)` group.
        let bottom = html
            .find("rdap-icon rdap-bottom")
            .unwrap_or_else(|| panic!("bottom scope icon missing: {html}"));
        let a_link = html
            .find(">A</a>")
            .unwrap_or_else(|| panic!("A link missing: {html}"));
        assert!(bottom < a_link, "A should trail the scope icons: {html}");
        assert!(
            !html.contains(") (\u{2315}"),
            "should be one combined paren, not two: {html}"
        );
        // exactly one magnifier glyph (the bare anchor, not a second
        // `dns_query_suffix_html` accidentally appended)
        assert_eq!(
            html.matches('\u{2315}').count(),
            1,
            "expected a single magnifier glyph: {html}"
        );
    }

    #[test]
    fn reverse_ipv6_domain_gets_only_an_aaaa_dns_link() {
        // GIVEN an IPv6 reverse-DNS domain (ip6.arpa)
        let json = r#"{
            "objectClassName": "domain",
            "handle": "8.b.d.0.1.0.0.2.ip6.arpa",
            "ldhName": "8.b.d.0.1.0.0.2.ip6.arpa"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the name carries a single cross-app AAAA link (NOT A)
        // targeting the reverse name itself, alongside the rdns scope links
        assert!(
            html.contains("href=\"../dns-explorer?name=8.b.d.0.1.0.0.2.ip6.arpa&amp;type=AAAA\""),
            "missing AAAA link: {html}"
        );
        assert!(
            !html.contains("type=A\""),
            "IPv6 reverse name should not get an A link: {html}"
        );
        assert!(
            html.contains("queryType = 'rdns_ipv6_top'"),
            "scope links should remain: {html}"
        );
        // exactly one magnifier glyph
        assert_eq!(
            html.matches('\u{2315}').count(),
            1,
            "expected a single magnifier glyph: {html}"
        );
    }

    #[test]
    fn reverse_domain_trailing_dot_strips_dot_from_a_aaaa_query() {
        // GIVEN a reverse-DNS name with a trailing root period
        let json = r#"{
            "objectClassName": "domain",
            "handle": "1.192.in-addr.arpa",
            "ldhName": "1.192.in-addr.arpa."
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the A/AAAA query value drops the trailing dot but display keeps it
        assert!(
            html.contains("href=\"../dns-explorer?name=1.192.in-addr.arpa&amp;type=A\""),
            "trailing dot leaked into A query: {html}"
        );
        assert!(
            !html.contains("in-addr.arpa.&amp;type=A"),
            "trailing dot leaked into A query: {html}"
        );
        assert!(
            html.contains("1.192.in-addr.arpa."),
            "display lost the dot: {html}"
        );
    }

    #[test]
    fn reverse_domain_hostile_name_is_escaped_on_combined_path() {
        // GIVEN a reverse-DNS name carrying attribute- and query-breaking
        // characters (still ends in in-addr.arpa so it classifies as rdns)
        let json = r#"{
            "objectClassName": "domain",
            "handle": "X",
            "ldhName": "x\"y&z#1.in-addr.arpa"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the A href percent-encodes the query metacharacters
        // (`"`, `&`, `#`) so none can smuggle a parameter or fragment
        assert!(html.contains("%22"), "quote not percent-encoded: {html}");
        assert!(
            html.contains("%26"),
            "ampersand not percent-encoded: {html}"
        );
        assert!(html.contains("%23"), "hash not percent-encoded: {html}");
        // and the in-page click attribute carries no raw double quote
        assert!(
            !html.contains("query = 'x\""),
            "raw quote in click attr: {html}"
        );
        // the A link still targets the (encoded) reverse name; an IPv4
        // reverse name gets no AAAA link
        assert!(html.contains("type=A\""), "missing A link: {html}");
        assert!(
            !html.contains("type=AAAA"),
            "IPv4 reverse should have no AAAA link: {html}"
        );
    }

    #[test]
    fn root_dot_only_name_renders_no_empty_query_suffix() {
        // GIVEN a forward name that is just the root dot (canon is empty)
        let json = r#"{
            "objectClassName": "domain",
            "handle": "ROOT",
            "ldhName": "."
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN no (⌕ A AAAA) suffix is emitted (no stray empty parentheses)
        assert!(!html.contains("ns_query_suffix"), "{html}");
        assert!(!html.contains("dns-explorer"), "{html}");
    }

    #[test]
    fn domain_name_has_copy_button() {
        // GIVEN a forward domain
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the Name row carries a copy button with the domain name
        assert!(html.contains("copyToClipboard('example.com')"), "{html}");
    }

    #[test]
    fn reverse_domain_name_copy_strips_trailing_dot() {
        // GIVEN a reverse-DNS name with a trailing root dot
        let json = r#"{
            "objectClassName": "domain",
            "handle": "1.192.in-addr.arpa",
            "ldhName": "1.192.in-addr.arpa."
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the copy value is the canonical (dot-stripped) name
        assert!(
            html.contains("copyToClipboard('1.192.in-addr.arpa')"),
            "{html}"
        );
        assert!(
            !html.contains("copyToClipboard('1.192.in-addr.arpa.'"),
            "trailing dot leaked into copy value: {html}"
        );
    }

    #[test]
    fn forward_domain_with_trailing_dot_copies_clean() {
        // GIVEN a forward (non-reverse) domain with a trailing root dot
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com."
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the copy value is the dot-stripped name
        assert!(html.contains("copyToClipboard('example.com')"), "{html}");
        assert!(
            !html.contains("copyToClipboard('example.com.'"),
            "trailing dot leaked into copy value: {html}"
        );
    }

    #[test]
    fn domain_handle_has_copy_button() {
        // GIVEN a domain with a handle
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com"
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = domain_html(&domain, "rdap.example", "");

        // THEN the Handle row carries a copy button for the handle
        assert!(html.contains("copyToClipboard('EXAMPLE-COM')"), "{html}");
    }

    #[test]
    fn domain_related_link_urls_are_extracted_and_deduped() {
        let json = r#"{
            "objectClassName": "domain",
            "handle": "EXAMPLE-COM",
            "ldhName": "example.com",
            "links": [
                {"rel": "self", "href": "https://rdap.example/domain/example.com"},
                {"rel": "related", "href": "https://rdap.example/entity/299"},
                {"rel": "related", "value": "https://rdap.example/entity/300"},
                {"rel": "related", "href": "https://rdap.example/entity/299"}
            ]
        }"#;
        let domain: Domain = serde_json::from_str(json).unwrap();
        let urls = related_link_urls(&domain);
        assert_eq!(
            urls,
            vec![
                "https://rdap.example/entity/299".to_string(),
                "https://rdap.example/entity/300".to_string()
            ]
        );
    }

    #[test]
    fn related_link_with_rdap_json_type_is_followed() {
        // GIVEN a related link explicitly typed application/rdap+json
        let json = r#"{
            "objectClassName": "domain",
            "ldhName": "example.com",
            "links": [
                {"rel": "related", "type": "application/rdap+json", "href": "https://rdap.example/entity/299"}
            ]
        }"#;
        // WHEN extracting related referral URLs
        let domain: Domain = serde_json::from_str(json).unwrap();
        let urls = related_link_urls(&domain);
        // THEN the link is followed
        assert_eq!(urls, vec!["https://rdap.example/entity/299".to_string()]);
    }

    #[test]
    fn related_link_with_non_rdap_type_is_not_followed() {
        // GIVEN related links with non-RDAP media types next to an untyped one
        let json = r#"{
            "objectClassName": "domain",
            "ldhName": "example.com",
            "links": [
                {"rel": "related", "type": "text/html", "href": "https://example.com/whois"},
                {"rel": "related", "type": "application/geofeed+csv", "href": "https://example.com/feed.csv"},
                {"rel": "related", "type": "", "href": "https://example.com/empty-type"},
                {"rel": "related", "href": "https://rdap.example/entity/299"}
            ]
        }"#;
        // WHEN extracting related referral URLs
        let domain: Domain = serde_json::from_str(json).unwrap();
        let urls = related_link_urls(&domain);
        // THEN only the untyped link is followed
        assert_eq!(urls, vec!["https://rdap.example/entity/299".to_string()]);
    }

    #[test]
    fn related_link_rdap_json_type_with_parameters_is_followed() {
        // GIVEN an rdap+json media type with a trailing charset parameter
        let json = r#"{
            "objectClassName": "domain",
            "ldhName": "example.com",
            "links": [
                {"rel": "related", "type": "application/rdap+json; charset=UTF-8", "href": "https://rdap.example/entity/299"}
            ]
        }"#;
        // WHEN extracting related referral URLs
        let domain: Domain = serde_json::from_str(json).unwrap();
        let urls = related_link_urls(&domain);
        // THEN the link is followed
        assert_eq!(urls, vec!["https://rdap.example/entity/299".to_string()]);
    }

    #[test]
    fn related_link_rdap_json_type_is_case_insensitive() {
        // GIVEN a mixed-case rdap+json media type
        let json = r#"{
            "objectClassName": "domain",
            "ldhName": "example.com",
            "links": [
                {"rel": "related", "type": "APPLICATION/RDAP+JSON", "href": "https://rdap.example/entity/299"}
            ]
        }"#;
        // WHEN extracting related referral URLs
        let domain: Domain = serde_json::from_str(json).unwrap();
        let urls = related_link_urls(&domain);
        // THEN the link is followed
        assert_eq!(urls, vec!["https://rdap.example/entity/299".to_string()]);
    }
}
