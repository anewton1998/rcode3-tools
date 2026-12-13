use icann_rdap_common::prelude::Nameserver;

use super::common::append_common;
use super::html::{
    addr_with_scopes, dns_query_suffix_html, kv_table, mono, push_unicode, render, row, title,
    with_copy,
};

pub(crate) fn nameserver_html(ns: &Nameserver, authority: &str, anchor: &str) -> String {
    let oc = &ns.object_common;
    let mut summary = Vec::new();
    if let Some(name) = ns.ldh_name.as_deref() {
        // Copy the canonical name (trailing root dot stripped), matching
        // the domain-name policy. The (⌕ A AAAA) suffix queries the
        // sibling DNS Explorer for the nameserver's address records.
        let canon = name.trim_end_matches('.');
        summary.push(row(
            "Name",
            &with_copy(
                format!("{} {}", mono(name), dns_query_suffix_html(canon)),
                canon,
            ),
        ));
    }
    push_unicode(
        &mut summary,
        ns.unicode_name.as_deref(),
        ns.ldh_name.as_deref(),
    );
    if let Some(ip) = &ns.ip_addresses {
        if let Some(v4) = &ip.v4 {
            for s in v4.vec() {
                let addr = s.to_string();
                summary.push(row(
                    "IPv4",
                    &with_copy(addr_with_scopes(&addr, "ip_v4_addr"), &addr),
                ));
            }
        }
        if let Some(v6) = &ip.v6 {
            for s in v6.vec() {
                let addr = s.to_string();
                summary.push(row(
                    "IPv6",
                    &with_copy(addr_with_scopes(&addr, "ip_v6_addr"), &addr),
                ));
            }
        }
    }
    if let Some(handle) = oc.handle.as_deref() {
        summary.push(row("Handle", &with_copy(mono(handle), handle)));
    }

    let mut parts = vec![
        title("Nameserver", ns.ldh_name.as_deref()),
        kv_table(&summary),
    ];
    append_common(&mut parts, authority, oc, &ns.common, anchor);
    render(parts, anchor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nameserver_renders_ip_addresses() {
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com",
            "status": ["active"],
            "ipAddresses": {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]}
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();
        let html = nameserver_html(&ns, "rdap.example", "");
        assert!(html.contains("IPv4"), "{html}");
        assert!(html.contains("192.0.2.1"), "{html}");
        assert!(html.contains("IPv6"), "{html}");
    }

    #[test]
    fn nameserver_ip_addresses_are_lookup_links() {
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com",
            "status": ["active"],
            "ipAddresses": {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]}
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();
        let html = nameserver_html(&ns, "rdap.example", "");
        assert!(
            html.contains("query = '192.0.2.1'; queryType = 'ip_v4_addr'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '2001:db8::1'; queryType = 'ip_v6_addr'; lookup()"),
            "{html}"
        );
    }

    #[test]
    fn multiple_nameserver_ips_each_get_their_own_row() {
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com",
            "status": ["active"],
            "ipAddresses": {"v4": ["192.0.2.1", "192.0.2.2"], "v6": ["2001:db8::1", "2001:db8::2"]}
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();
        let html = nameserver_html(&ns, "rdap.example", "");
        let v4_rows = html.matches("<td class=\"data_key\">IPv4</td>").count();
        let v6_rows = html.matches("<td class=\"data_key\">IPv6</td>").count();
        assert_eq!(v4_rows, 2, "expected one IPv4 row per address: {html}");
        assert_eq!(v6_rows, 2, "expected one IPv6 row per address: {html}");
        assert!(
            html.contains("query = '192.0.2.2'; queryType = 'ip_v4_addr'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '2001:db8::2'; queryType = 'ip_v6_addr'; lookup()"),
            "{html}"
        );
        // addresses must not be comma-joined into a single cell
        assert!(!html.contains("192.0.2.1, 192.0.2.2"), "{html}");
    }

    #[test]
    fn nameserver_ips_are_followed_by_ip_label_and_scope_icons() {
        // GIVEN a nameserver with a v4 and a v6 address
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com",
            "status": ["active"],
            "ipAddresses": {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]}
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = nameserver_html(&ns, "rdap.example", "");

        // THEN each address is followed by "(⌕ …)" with the four scope icon links
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
        for scope in ["top", "up", "down", "bottom"] {
            assert!(
                html.contains(&format!(
                    "query = '192.0.2.1'; queryType = 'ip_v4_addr_{scope}'; lookup()"
                )),
                "missing v4 {scope} scope link: {html}"
            );
            assert!(
                html.contains(&format!(
                    "query = '2001:db8::1'; queryType = 'ip_v6_addr_{scope}'; lookup()"
                )),
                "missing v6 {scope} scope link: {html}"
            );
            assert!(
                html.contains(&format!("class=\"rdap-icon rdap-{scope}\"")),
                "missing {scope} icon: {html}"
            );
        }
    }

    #[test]
    fn nameserver_ips_carry_ptr_and_rdns_reverse_query_links() {
        // GIVEN a nameserver with a v4 and a v6 address
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com",
            "ipAddresses": {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]}
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = nameserver_html(&ns, "rdap.example", "");

        // THEN each address row carries a PTR link to its reverse-arpa name
        assert!(
            html.contains("../dns-explorer?name=1.2.0.192.in-addr.arpa&amp;type=PTR"),
            "missing v4 PTR link: {html}"
        );
        assert!(
            html.contains("ip6.arpa&amp;type=PTR"),
            "missing v6 PTR link: {html}"
        );
        // and an in-page RDNS query link for the bare address
        assert!(
            html.contains("query = 'rdns:192.0.2.1'; queryType = 'auto'; lookup()"),
            "missing v4 RDNS link: {html}"
        );
        assert!(
            html.contains("query = 'rdns:2001:db8::1'; queryType = 'auto'; lookup()"),
            "missing v6 RDNS link: {html}"
        );
        // and the PTR trails the scope icons, with RDNS trailing the PTR
        let icon = html.find("rdap-icon rdap-top").expect("top icon: {html}");
        let ptr = html.find(">PTR</a>").expect("PTR link: {html}");
        let rdns = html.find(">RDNS</span>").expect("RDNS link: {html}");
        assert!(icon < ptr, "PTR should trail the scope icons: {html}");
        assert!(ptr < rdns, "RDNS should trail the PTR: {html}");
    }

    #[test]
    fn nameserver_name_and_ips_have_copy_buttons() {
        // GIVEN a nameserver with a name and v4/v6 addresses
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com",
            "status": ["active"],
            "ipAddresses": {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]}
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = nameserver_html(&ns, "rdap.example", "");

        // THEN the name and each address have a copy button
        assert!(
            html.contains("copyToClipboard('ns1.example.com')"),
            "{html}"
        );
        assert!(html.contains("copyToClipboard('192.0.2.1')"), "{html}");
        assert!(html.contains("copyToClipboard('2001:db8::1')"), "{html}");
    }

    #[test]
    fn nameserver_handle_has_copy_button() {
        // GIVEN a nameserver with a handle
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com"
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = nameserver_html(&ns, "rdap.example", "");

        // THEN the Handle row carries a copy button for the handle
        assert!(html.contains("copyToClipboard('NS1-X')"), "{html}");
    }

    #[test]
    fn nameserver_name_gets_dns_explorer_a_aaaa_links() {
        // GIVEN a nameserver
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com"
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = nameserver_html(&ns, "rdap.example", "");

        // THEN the Name row carries the (⌕ A AAAA) cross-app DNS links
        assert!(html.contains("class=\"ns_query_suffix\""), "{html}");
        assert!(
            html.contains("href=\"../dns-explorer?name=ns1.example.com&amp;type=A\""),
            "missing A link: {html}"
        );
        assert!(
            html.contains("href=\"../dns-explorer?name=ns1.example.com&amp;type=AAAA\""),
            "missing AAAA link: {html}"
        );
    }

    #[test]
    fn nameserver_trailing_dot_name_copies_clean() {
        let json = r#"{
            "objectClassName": "nameserver",
            "handle": "NS1-X",
            "ldhName": "ns1.example.com."
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = nameserver_html(&ns, "rdap.example", "");

        // THEN the copy value is the dot-stripped canonical name
        assert!(
            html.contains("copyToClipboard('ns1.example.com')"),
            "{html}"
        );
        assert!(
            !html.contains("copyToClipboard('ns1.example.com.'"),
            "trailing dot leaked into copy value: {html}"
        );
    }

    #[test]
    fn nameserver_ip_addresses_carry_aim_cross_app_links() {
        // GIVEN a nameserver with a v4 and a v6 address
        let json = r#"{
            "objectClassName": "nameserver",
            "ldhName": "ns1.example.com",
            "ipAddresses": {
                "v4": ["192.0.2.53"],
                "v6": ["2001:db8::53"]
            }
        }"#;
        let ns: Nameserver = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = nameserver_html(&ns, "rdap.example", "");

        // THEN each address carries an AIM link (the host name does not)
        assert_eq!(html.matches(">AIM</a>").count(), 2, "{html}");
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.53\""),
            "missing v4 AIM link: {html}"
        );
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=2001%3Adb8%3A%3A53\""),
            "missing v6 AIM link: {html}"
        );
    }
}
