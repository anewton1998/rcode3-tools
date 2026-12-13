use icann_rdap_common::prelude::Network;

use super::common::append_common;
use super::html::{addr_with_scopes, escape, kv_table, mono, render, row, title, with_copy};

/// Picks the address lookup query-type base code from the address string.
/// Appending `_top`/`_up`/`_down`/`_bottom` yields the scoped variants.
fn addr_query_type(s: &str) -> &'static str {
    if s.contains(':') {
        "ip_v6_addr"
    } else {
        "ip_v4_addr"
    }
}

pub(crate) fn network_html(net: &Network, authority: &str, anchor: &str) -> String {
    let oc = &net.object_common;
    let label = net.name.as_deref().or(net.start_address.as_deref());
    let mut summary = Vec::new();
    if let Some(s) = net.start_address.as_deref() {
        summary.push(row(
            "Start Address",
            &with_copy(addr_with_scopes(s, addr_query_type(s)), s),
        ));
    }
    if let Some(e) = net.end_address.as_deref() {
        summary.push(row(
            "End Address",
            &with_copy(addr_with_scopes(e, addr_query_type(e)), e),
        ));
    }
    if let Some(cidrs) = &net.cidr0_cidrs {
        for cidr in cidrs {
            if let Some(prefix) = &cidr.prefix {
                let (prefix_str, query_type) = match prefix {
                    icann_rdap_common::prelude::Cidr0CidrPrefix::V4Prefix(v) => {
                        (v.to_string(), "ip_v4_cidr")
                    }
                    icann_rdap_common::prelude::Cidr0CidrPrefix::V6Prefix(v) => {
                        (v.to_string(), "ip_v6_cidr")
                    }
                };
                let cidr_value = match &cidr.length {
                    Some(length) => format!("{prefix_str}/{length}"),
                    None => prefix_str,
                };
                summary.push(row(
                    "CIDR",
                    &with_copy(addr_with_scopes(&cidr_value, query_type), &cidr_value),
                ));
            }
        }
    }
    if let Some(name) = net.name.as_deref() {
        summary.push(row("Name", &with_copy(escape(name), name)));
    }
    if let Some(v) = net.ip_version.as_deref() {
        summary.push(row("IP Version", &escape(v)));
    }
    if let Some(t) = net.network_type.as_deref() {
        summary.push(row("Type", &escape(t)));
    }
    if let Some(p) = net.parent_handle.as_deref() {
        summary.push(row("Parent Handle", &with_copy(mono(p), p)));
    }
    if let Some(h) = oc.handle.as_deref() {
        summary.push(row("Handle", &with_copy(mono(h), h)));
    }

    let mut parts = vec![title("Network", label), kv_table(&summary)];
    append_common(&mut parts, authority, oc, &net.common, anchor);
    render(parts, anchor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_renders_addresses() {
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "ipVersion": "4",
            "name": "TEST-NET-1",
            "type": "allocation"
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();
        let html = network_html(&net, "rdap.example", "");
        assert!(html.contains("Start Address"), "{html}");
        assert!(html.contains("192.0.2.0"), "{html}");
        assert!(html.contains("TEST-NET-1"), "{html}");
    }

    #[test]
    fn network_addresses_and_cidrs_are_lookup_links() {
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "ipVersion": "4",
            "cidr0_cidrs": [
                {"v4prefix": "192.0.2.0", "length": 24},
                {"v6prefix": "2001:db8::", "length": 32}
            ]
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();
        let html = network_html(&net, "rdap.example", "");
        assert!(
            html.contains("query = '192.0.2.0'; queryType = 'ip_v4_addr'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '192.0.2.255'; queryType = 'ip_v4_addr'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '192.0.2.0/24'; queryType = 'ip_v4_cidr'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '2001:db8::/32'; queryType = 'ip_v6_cidr'; lookup()"),
            "{html}"
        );
    }

    #[test]
    fn addresses_are_followed_by_ip_label_and_scope_icons() {
        // GIVEN a network with a v4 start and a v6 end address
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "startAddress": "192.0.2.0",
            "endAddress": "2001:db8::1"
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN each address is followed by "(⌕ …)" with the four scope icon links
        for scope in ["top", "up", "down", "bottom"] {
            assert!(
                html.contains(&format!(
                    "query = '192.0.2.0'; queryType = 'ip_v4_addr_{scope}'; lookup()"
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
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
        // the parenthesised glyph group must sit between the address link and the icons
        let link = html
            .find("query = '192.0.2.0'; queryType = 'ip_v4_addr';")
            .expect("address link: {html}");
        let sep = html.find("(\u{2315}").expect("search glyph: {html}");
        let icon = html.find("rdap-icon rdap-top").expect("top icon: {html}");
        assert!(link < sep && sep < icon, "search glyph misplaced: {html}");
    }

    #[test]
    fn bare_addresses_carry_ptr_and_rdns_links_but_cidrs_do_not() {
        // GIVEN a network with bare start/end addresses and a CIDR entry
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "startAddress": "192.0.2.1",
            "endAddress": "2001:db8::1",
            "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}]
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN the bare addresses carry a PTR link to their reverse-arpa names
        assert!(
            html.contains("../dns-explorer?name=1.2.0.192.in-addr.arpa&amp;type=PTR"),
            "missing v4 PTR link: {html}"
        );
        assert!(
            html.contains("ip6.arpa&amp;type=PTR"),
            "missing v6 PTR link: {html}"
        );
        // and an in-page RDNS query link for each bare address
        assert!(
            html.contains("query = 'rdns:192.0.2.1'; queryType = 'auto'; lookup()"),
            "missing v4 RDNS link: {html}"
        );
        assert!(
            html.contains("query = 'rdns:2001:db8::1'; queryType = 'auto'; lookup()"),
            "missing v6 RDNS link: {html}"
        );
        // but the CIDR row does not get an RDNS link
        assert!(
            !html.contains("query = 'rdns:192.0.2.0/24'"),
            "CIDR should have no RDNS link: {html}"
        );
        assert_eq!(
            html.matches(">RDNS</span>").count(),
            2,
            "only the two bare addresses should carry RDNS links: {html}"
        );
        // and the PTR trails the scope icons, with RDNS trailing the PTR
        let icon = html.find("rdap-icon rdap-top").expect("top icon: {html}");
        let ptr = html.find(">PTR</a>").expect("PTR link: {html}");
        let rdns = html.find(">RDNS</span>").expect("RDNS link: {html}");
        assert!(icon < ptr, "PTR should trail the scope icons: {html}");
        assert!(ptr < rdns, "RDNS should trail the PTR: {html}");
    }

    #[test]
    fn cidr_without_length_still_gets_scope_icons() {
        // GIVEN a CIDR entry with no length
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "cidr0_cidrs": [{"v4prefix": "192.0.2.0"}]
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN the bare prefix gets the lookup link and cidr-scoped icons
        assert!(
            html.contains("query = '192.0.2.0'; queryType = 'ip_v4_cidr'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '192.0.2.0'; queryType = 'ip_v4_cidr_top'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '192.0.2.0'; queryType = 'ip_v4_cidr_bottom'; lookup()"),
            "{html}"
        );
    }

    #[test]
    fn cidrs_are_followed_by_ip_label_and_cidr_scoped_icons() {
        // GIVEN a network with v4 and v6 CIDR entries
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "cidr0_cidrs": [
                {"v4prefix": "192.0.2.0", "length": 24},
                {"v6prefix": "2001:db8::", "length": 32}
            ]
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN each CIDR is followed by "(⌕ …)" with cidr-scoped icon links
        for scope in ["top", "up", "down", "bottom"] {
            assert!(
                html.contains(&format!(
                    "query = '192.0.2.0/24'; queryType = 'ip_v4_cidr_{scope}'; lookup()"
                )),
                "missing v4 cidr {scope} scope link: {html}"
            );
            assert!(
                html.contains(&format!(
                    "query = '2001:db8::/32'; queryType = 'ip_v6_cidr_{scope}'; lookup()"
                )),
                "missing v6 cidr {scope} scope link: {html}"
            );
        }
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
    }

    #[test]
    fn network_handles_have_copy_buttons() {
        // GIVEN a network with a handle and a parent handle
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "parentHandle": "NET-PARENT",
            "startAddress": "192.0.2.0"
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN both handle rows carry copy buttons
        assert!(html.contains("copyToClipboard('NET-1')"), "{html}");
        assert!(html.contains("copyToClipboard('NET-PARENT')"), "{html}");
    }

    #[test]
    fn network_name_has_copy_button_after_address_rows() {
        // GIVEN a network with a name and address rows
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "name": "TEST-NET-1",
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}]
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN the name has a copy button
        assert!(html.contains("copyToClipboard('TEST-NET-1')"), "{html}");
        // and the Name row comes after the CIDR/address rows
        let cidr_at = html
            .find("query = '192.0.2.0/24'")
            .expect("cidr row: {html}");
        let name_at = html
            .find("<td class=\"data_key\">Name</td>")
            .expect("name row: {html}");
        assert!(
            cidr_at < name_at,
            "Name should follow the address rows: {html}"
        );
    }

    #[test]
    fn network_addresses_and_cidrs_have_copy_buttons() {
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}]
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN each address and the CIDR have a copy button
        assert!(html.contains("copyToClipboard('192.0.2.0')"), "{html}");
        assert!(html.contains("copyToClipboard('192.0.2.255')"), "{html}");
        assert!(html.contains("copyToClipboard('192.0.2.0/24')"), "{html}");
    }

    #[test]
    fn network_addresses_and_cidrs_carry_aim_cross_app_links() {
        // GIVEN a network with a v4 start, a v4 end, and a CIDR
        let json = r#"{
            "objectClassName": "network",
            "handle": "NET-1",
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}]
        }"#;
        let net: Network = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = network_html(&net, "rdap.example", "");

        // THEN all three resource rows carry an AIM link to the mapper
        assert_eq!(html.matches(">AIM</a>").count(), 3, "{html}");
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.0\""),
            "missing start address AIM link: {html}"
        );
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.255\""),
            "missing end address AIM link: {html}"
        );
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=192.0.2.0%2F24\""),
            "missing CIDR AIM link: {html}"
        );
    }
}
