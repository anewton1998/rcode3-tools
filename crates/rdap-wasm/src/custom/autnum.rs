use icann_rdap_common::prelude::Autnum;

use super::common::append_common;
use super::html::{asn_with_scopes, escape, kv_table, mono, render, row, title, with_copy};

pub(crate) fn autnum_html(a: &Autnum, authority: &str, anchor: &str) -> String {
    let oc = &a.object_common;
    let start = a.start_autnum.as_ref().and_then(|n| n.as_u32());
    // `endAutnum` is optional per RFC 9083; a single-ASN allocation
    // implicitly ends where it starts, so an absent end falls back to the
    // start value. A present-but-invalid end renders no row, mirroring
    // how an invalid start behaves.
    let end = match &a.end_autnum {
        Some(n) => n.as_u32(),
        None => start,
    };
    let label = start.map(|s| format!("AS{s}"));

    let mut summary = Vec::new();
    if let Some(s) = start {
        // Query value is the bare ASN (no "AS" prefix); the prefix is
        // display-only, and the copy button copies the bare number too.
        let bare = s.to_string();
        summary.push(row(
            "Start AS",
            &with_copy(asn_with_scopes(&bare, &mono(&format!("AS{s}"))), &bare),
        ));
    }
    if let Some(e) = end {
        let bare = e.to_string();
        summary.push(row(
            "End AS",
            &with_copy(asn_with_scopes(&bare, &mono(&format!("AS{e}"))), &bare),
        ));
    }
    if let Some(n) = a.name.as_deref() {
        summary.push(row("Name", &with_copy(escape(n), n)));
    }
    if let Some(t) = a.autnum_type.as_deref() {
        summary.push(row("Type", &escape(t)));
    }
    if let Some(c) = a.country.as_deref() {
        summary.push(row("Country", &escape(c)));
    }
    if let Some(h) = oc.handle.as_deref() {
        summary.push(row("Handle", &with_copy(mono(h), h)));
    }

    let mut parts = vec![title("Autnum", label.as_deref()), kv_table(&summary)];
    append_common(&mut parts, authority, oc, &a.common, anchor);
    render(parts, anchor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autnum_renders_as_numbers() {
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169",
            "startAutnum": 15169,
            "endAutnum": 15169,
            "name": "GOOGLE",
            "type": "allocation",
            "country": "US"
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();
        let html = autnum_html(&a, "rdap.example", "");
        assert!(html.contains("Start AS"), "{html}");
        assert!(html.contains("AS15169"), "{html}");
        assert!(html.contains("GOOGLE"), "{html}");
    }

    #[test]
    fn autnum_start_end_are_lookup_links_without_as_prefix() {
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169-15170",
            "startAutnum": 15169,
            "endAutnum": 15170
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();
        let html = autnum_html(&a, "rdap.example", "");
        assert!(
            html.contains("query = '15169'; queryType = 'as_number'; lookup()"),
            "{html}"
        );
        assert!(
            html.contains("query = '15170'; queryType = 'as_number'; lookup()"),
            "{html}"
        );
        // the "AS" prefix must not leak into the query value
        assert!(
            !html.contains("query = 'AS"),
            "query value should not carry the AS prefix: {html}"
        );
    }

    #[test]
    fn as_numbers_are_followed_by_srch_label_and_scope_icons() {
        // GIVEN an autnum with distinct start and end ASNs
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169-15170",
            "startAutnum": 15169,
            "endAutnum": 15170
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN each ASN is followed by "(⌕ …)" with the four scope icon links
        assert!(html.contains("(\u{2315}"), "missing search glyph: {html}");
        for asn in ["15169", "15170"] {
            for scope in ["top", "up", "down", "bottom"] {
                assert!(
                    html.contains(&format!(
                        "query = '{asn}'; queryType = 'as_number_{scope}'; lookup()"
                    )),
                    "missing {asn} {scope} scope link: {html}"
                );
                assert!(
                    html.contains(&format!("class=\"rdap-icon rdap-{scope}\"")),
                    "missing {scope} icon: {html}"
                );
            }
        }
    }

    #[test]
    fn autnum_handle_and_name_have_copy_buttons() {
        // GIVEN an autnum with a handle and a name
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169",
            "startAutnum": 15169,
            "name": "GOOGLE"
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN the handle and the name each carry a copy button
        assert!(html.contains("copyToClipboard('AS15169')"), "{html}");
        assert!(html.contains("copyToClipboard('GOOGLE')"), "{html}");
    }

    #[test]
    fn as_numbers_have_copy_button_with_bare_number() {
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169-15170",
            "startAutnum": 15169,
            "endAutnum": 15170
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN each ASN has a copy button carrying the bare number
        // (not the display-only "AS" prefix)
        assert!(html.contains("copyToClipboard('15169')"), "{html}");
        assert!(html.contains("copyToClipboard('15170')"), "{html}");
        assert!(
            !html.contains("copyToClipboard('AS15169')"),
            "start AS copy value should not carry the AS prefix: {html}"
        );
        assert!(
            !html.contains("copyToClipboard('AS15170')"),
            "end AS copy value should not carry the AS prefix: {html}"
        );
    }

    #[test]
    fn single_asn_still_renders_end_as_row() {
        // GIVEN an autnum whose end equals its start
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169",
            "startAutnum": 15169,
            "endAutnum": 15169
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN the End AS row is present with the same links and icons
        assert!(html.contains("End AS"), "{html}");
        assert!(
            html.contains("query = '15169'; queryType = 'as_number'; lookup()"),
            "{html}"
        );
        assert!(html.contains("copyToClipboard('15169')"), "{html}");
        for scope in ["top", "up", "down", "bottom"] {
            assert!(
                html.contains(&format!(
                    "query = '15169'; queryType = 'as_number_{scope}'; lookup()"
                )),
                "missing {scope} scope link: {html}"
            );
        }
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=15169\""),
            "missing AIM link: {html}"
        );
    }

    #[test]
    fn missing_end_autnum_falls_back_to_start() {
        // GIVEN an autnum with no endAutnum at all
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169",
            "startAutnum": 15169
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN the End AS row shows the start value as fallback
        assert!(html.contains("End AS"), "{html}");
        assert!(html.contains("AS15169"), "{html}");
        assert!(html.contains("copyToClipboard('15169')"), "{html}");
    }

    #[test]
    fn no_autnum_values_renders_no_end_as_row() {
        // GIVEN an autnum with neither startAutnum nor endAutnum
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "X"
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN no End AS row is rendered (nothing to fall back to)
        assert!(!html.contains("End AS"), "{html}");
    }

    #[test]
    fn present_but_invalid_end_autnum_renders_no_end_as_row() {
        // GIVEN an endAutnum the server sent in an unparseable form
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169",
            "startAutnum": 15169,
            "endAutnum": "not-a-number"
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN no End AS row: the start value must not be fabricated
        // as an endpoint the server never sent
        assert!(!html.contains("End AS"), "{html}");
        assert!(html.contains("Start AS"), "{html}");
    }

    #[test]
    fn autnum_asns_carry_aim_cross_app_links() {
        // GIVEN an autnum range with a start and an end AS
        let json = r#"{
            "objectClassName": "autnum",
            "handle": "AS15169-15170",
            "startAutnum": 15169,
            "endAutnum": 15170
        }"#;
        let a: Autnum = serde_json::from_str(json).unwrap();

        // WHEN rendered
        let html = autnum_html(&a, "rdap.example", "");

        // THEN each AS carries an AIM link to the sibling ASN-IP Mapper,
        // keyed on the bare number
        assert_eq!(html.matches(">AIM</a>").count(), 2, "{html}");
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=15169\""),
            "missing start AS AIM link: {html}"
        );
        assert!(
            html.contains("href=\"../asn-ip-mapper?query=15170\""),
            "missing end AS AIM link: {html}"
        );
    }
}
