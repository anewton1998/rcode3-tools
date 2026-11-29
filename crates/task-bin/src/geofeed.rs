//! RFC 8805 geofeed validation.
//!
//! A *geofeed* (RFC 8805) is a UTF-8, line-oriented CSV file that maps IP
//! prefixes to coarse geolocation. This module validates the **bytes** of a
//! downloaded feed and reports, per line, which fields failed so the caller can
//! log the offending field name and value.
//!
//! The validation follows the reference validator in RFC 8805 Appendix A but is
//! deliberately **lenient** (no full ISO 3166 lookup, private space not
//! rejected):
//!
//! - Encoding: the whole file MUST be UTF-8 (a hard failure). A leading UTF-8
//!   BOM is stripped so it cannot poison the first entry.
//! - Comments / blanks: a line whose first non-whitespace character is `#` is a
//!   comment; blank lines are ignored (RFC 8805 §2.1). A `#` appearing *inside*
//!   a line (e.g. in a quoted city) is **not** a comment and is preserved.
//! - Each remaining line is RFC 4180 CSV of the form
//!   `ip_prefix,alpha2code,region,city,postal_code`.
//!   - `ip_prefix` (field 0) is REQUIRED: a bare IPv4/IPv6 address, or a CIDR
//!     network when it contains `/`. Unlike Appendix A, a non-canonical CIDR
//!     (host bits set, e.g. `192.0.2.5/24`) is **accepted** — canonicality is
//!     not required by the format.
//!   - `alpha2code` (field 1), if non-empty, must be exactly two ASCII letters.
//!   - `region` (field 2), if non-empty, must contain `-` with a valid alpha2
//!     first segment.
//!   - `city` / `postal_code` and any extra fields are not validated.
//!
//! A line is a *valid entry* only when every validated field passes. The file
//! is a geofeed iff it has at least one valid entry ([`GeofeedReport::is_geofeed`]).
//!
//! Design notes:
//! - The module is pure: it never logs. It returns [`FieldFailure`] records so
//!   the caller decides how loudly to complain, keeping this offline-testable.
//! - Offending values are truncated ([`VALUE_SAMPLE_LIMIT`]) so untrusted feed
//!   content cannot balloon a log line.
//! - Valid lines are also parsed into [`GeofeedReport::entries`] so the caller
//!   can persist each one as a queryable row without re-parsing the feed.

use std::net::IpAddr;

use ipnet::IpNet;
use thiserror::Error;

/// Max characters of an offending field value captured into a report/log line,
/// so a pathological value can never balloon the log.
const VALUE_SAMPLE_LIMIT: usize = 120;

/// Cap on the number of [`FieldFailure`]s retained in a report, so an
/// adversarial feed with millions of bad lines cannot drive unbounded heap
/// growth. When exceeded, [`GeofeedReport::failures_truncated`] is set and the
/// caller's log summary reports that more were dropped.
const MAX_TRACKED_FAILURES: usize = 20;

/// Hard failures that make the bytes unusable as a geofeed regardless of
/// per-line content.
#[derive(Debug, Error)]
pub enum GeofeedError {
    /// The bytes are not valid UTF-8 (RFC 8805 §2.1 requires UTF-8), with the
    /// byte offset at which decoding failed.
    #[error("geofeed is not valid UTF-8 (at byte {0})")]
    NotUtf8(usize),
}

/// A single field that failed RFC 8805 validation on a given line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldFailure {
    /// 1-based line number within the feed.
    pub line: usize,
    /// Stable field name: `"ip_prefix"`, `"alpha2code"` or `"region"`.
    pub field: &'static str,
    /// The offending raw value, truncated to [`VALUE_SAMPLE_LIMIT`] chars.
    pub value: String,
}

/// A valid geofeed line, parsed for persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidEntry {
    /// 1-based line number within the feed.
    pub line: usize,
    /// The line's IP network (a bare address is a host route).
    pub prefix: IpNet,
    /// Country-code field (field 1), as written.
    pub alpha2code: String,
    /// Region field (field 2), as written.
    pub region: String,
    /// City field (field 3), as written.
    pub city: String,
    /// Postal-code field (field 4), as written.
    pub postal_code: String,
}

/// Outcome of validating a geofeed's bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeofeedReport {
    /// Lines that parsed and whose validated fields all passed.
    pub valid_entries: usize,
    /// Lines that were neither blank nor comment but failed validation.
    pub invalid_entries: usize,
    /// The valid lines, parsed for persistence (in file order).
    pub entries: Vec<ValidEntry>,
    /// Field-level failures encountered, in file order, capped at
    /// [`MAX_TRACKED_FAILURES`].
    pub failures: Vec<FieldFailure>,
    /// `true` if more failures occurred than [`MAX_TRACKED_FAILURES`] (so
    /// `failures` is a truncated view).
    pub failures_truncated: bool,
}

impl GeofeedReport {
    /// Whether the bytes constitute a geofeed file: at least one valid entry.
    ///
    /// A file with zero valid entries (empty, only comments, or every line
    /// malformed) is *not* a geofeed and must not be stored.
    pub fn is_geofeed(&self) -> bool {
        self.valid_entries > 0
    }

    /// Record a field failure, bounding retained failures at
    /// [`MAX_TRACKED_FAILURES`] and flagging truncation beyond that.
    fn record_failure(&mut self, failure: FieldFailure) {
        if self.failures.len() < MAX_TRACKED_FAILURES {
            self.failures.push(failure);
        } else {
            self.failures_truncated = true;
        }
    }
}

/// Validate the raw bytes of a downloaded geofeed.
///
/// Returns [`GeofeedError::NotUtf8`] only when the bytes cannot be decoded as
/// UTF-8. Otherwise returns a [`GeofeedReport`] describing how many entries are
/// valid and which fields failed — the caller uses
/// [`GeofeedReport::is_geofeed`] as the file-level gate and logs
/// [`GeofeedReport::failures`] as warnings.
pub fn validate_geofeed(bytes: &[u8]) -> Result<GeofeedReport, GeofeedError> {
    let text = std::str::from_utf8(bytes).map_err(|e| GeofeedError::NotUtf8(e.valid_up_to()))?;
    // Strip a leading UTF-8 BOM so it cannot poison the first entry's prefix.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut report = GeofeedReport::default();

    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        // A line is a comment only when its first non-whitespace char is `#`
        // (RFC 8805 §2.1); a `#` inside a field is data, not a comment.
        let content = raw.trim();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        match parse_csv_line(content) {
            Some(fields) => validate_entry(line, &fields, &mut report),
            // A line that won't even CSV-parse has no usable prefix field.
            None => {
                report.invalid_entries += 1;
                report.record_failure(FieldFailure {
                    line,
                    field: "ip_prefix",
                    value: sample(content),
                });
            }
        }
    }

    Ok(report)
}

/// Validate one CSV record against the RFC 8805 field rules, folding the result
/// into `report`.
fn validate_entry(line: usize, fields: &[String], report: &mut GeofeedReport) {
    let field = |i: usize| fields.get(i).map(String::as_str).unwrap_or("");
    let mut valid = true;

    // Field 0: ip_prefix — REQUIRED. A `/` means CIDR (parse as a network),
    // otherwise a bare address (parse as a host address), per RFC 8805 §2.1.1.1.
    let prefix = field(0);
    let prefix_net = parse_prefix(prefix);
    if prefix_net.is_none() {
        valid = false;
        report.record_failure(FieldFailure {
            line,
            field: "ip_prefix",
            value: sample(prefix),
        });
    }

    // Field 1: alpha2code — optional, but if present must be two ASCII letters.
    let alpha2 = field(1);
    if !alpha2.is_empty() && !is_valid_alpha2(alpha2) {
        valid = false;
        report.record_failure(FieldFailure {
            line,
            field: "alpha2code",
            value: sample(alpha2),
        });
    }

    // Field 2: region — optional, but if present must look like ISO 3166-2.
    let region = field(2);
    if !region.is_empty() && !is_valid_region(region) {
        valid = false;
        report.record_failure(FieldFailure {
            line,
            field: "region",
            value: sample(region),
        });
    }

    if valid {
        report.valid_entries += 1;
        // `valid` implies the prefix parsed, so the expect is an invariant, not
        // a runtime check.
        report.entries.push(ValidEntry {
            line,
            prefix: prefix_net.expect("validated prefix parses"),
            alpha2code: alpha2.to_string(),
            region: region.to_string(),
            city: field(3).to_string(),
            postal_code: field(4).to_string(),
        });
    } else {
        report.invalid_entries += 1;
    }
}

/// Parse an RFC 8805 IP-prefix field into a network: a CIDR network when it
/// contains `/`, otherwise a bare address widened to a host route. `None` if
/// the field is not a valid address/CIDR.
fn parse_prefix(s: &str) -> Option<IpNet> {
    if s.contains('/') {
        s.parse::<IpNet>().ok()
    } else {
        s.parse::<IpAddr>().ok().map(IpNet::from)
    }
}

/// Two ASCII alphabetic characters (case-insensitive), per RFC 8805 §2.1.1.2.
fn is_valid_alpha2(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic())
}

/// An ISO 3166-2 style code: a `-` whose leading segment is a valid alpha2,
/// per RFC 8805 §2.1.1.3 (parity with the Appendix A validator).
fn is_valid_region(s: &str) -> bool {
    match s.split_once('-') {
        Some((prefix, _subdivision)) => is_valid_alpha2(prefix),
        None => false,
    }
}

/// Parse a single CSV line into its fields (RFC 4180 quoting). `None` if the
/// line cannot be parsed as CSV (e.g. an unbalanced quote).
fn parse_csv_line(line: &str) -> Option<Vec<String>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(line.as_bytes());
    let result = reader.records().next()?;
    let record = result.ok()?;
    Some(record.iter().map(str::to_string).collect())
}

/// Truncate `s` to at most [`VALUE_SAMPLE_LIMIT`] chars for safe logging.
fn sample(s: &str) -> String {
    s.chars().take(VALUE_SAMPLE_LIMIT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate(s: &str) -> GeofeedReport {
        validate_geofeed(s.as_bytes()).expect("utf-8")
    }

    #[test]
    fn accepts_a_well_formed_feed() {
        // GIVEN a feed with v4 + v6 entries at full granularity
        let report = validate(
            "192.0.2.0/25,US,US-AL,,\n\
             192.0.2.5,US,US-AL,Alabaster,\n\
             2001:db8::/32,PL,,,\n",
        );
        // THEN all three are valid, none invalid, no field failures
        assert_eq!(report.valid_entries, 3);
        assert_eq!(report.invalid_entries, 0);
        assert!(report.failures.is_empty());
        assert!(report.is_geofeed());
    }

    #[test]
    fn ignores_comments_and_blank_lines() {
        // GIVEN comments, blank lines and one real entry
        let report =
            validate("# a comment\n\n   \n198.51.100.0/24,DE,DE-BE,Berlin,\n   # trailing\n");
        // THEN only the one real entry counts
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.invalid_entries, 0);
    }

    #[test]
    fn hash_inside_a_quoted_field_is_not_a_comment() {
        // GIVEN a quoted city containing a `#`
        let report = validate("192.0.2.1,US,US-CA,\"City #1\",\n");
        // THEN the line is valid (the `#` is data, not a comment)
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].city, "City #1");
    }

    #[test]
    fn inline_hash_after_content_is_not_stripped() {
        // GIVEN a valid prefix with a `#` later on the line
        let report = validate("192.0.2.0/24,US,,note #5\n");
        // THEN the line is still valid and the `#` survives in the city field
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].city, "note #5");
    }

    #[test]
    fn indented_hash_line_is_a_comment() {
        // GIVEN a comment line with leading whitespace
        let report = validate("   # indented comment\n192.0.2.0/24,US,,,\n");
        // THEN the indented `#` line is skipped, the entry is kept
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.invalid_entries, 0);
    }

    #[test]
    fn rejects_non_utf8_bytes() {
        // GIVEN bytes that are not valid UTF-8
        let bytes = [0xff, 0xfe, 0x00, 0x41];
        // THEN validation fails hard
        assert!(matches!(
            validate_geofeed(&bytes),
            Err(GeofeedError::NotUtf8(_))
        ));
    }

    #[test]
    fn strips_a_leading_bom() {
        // GIVEN a feed prefixed with a UTF-8 BOM
        let bytes = [0xef, 0xbb, 0xbf];
        let mut with_bom = bytes.to_vec();
        with_bom.extend_from_slice(b"192.0.2.0/24,US,,,\n");
        // THEN the BOM is stripped and the entry validates
        let report = validate_geofeed(&with_bom).expect("utf-8");
        assert_eq!(report.valid_entries, 1);
        assert!(report.is_geofeed());
    }

    #[test]
    fn handles_crlf_line_endings() {
        // GIVEN a feed using the RFC-mandated CRLF delimiters
        let report = validate("192.0.2.0/24,US,,,\r\n2001:db8::/32,DE,,,\r\n");
        // THEN both entries validate (str::lines strips the CR)
        assert_eq!(report.valid_entries, 2);
    }

    #[test]
    fn failure_list_is_capped_and_flagged() {
        // GIVEN more invalid lines than MAX_TRACKED_FAILURES
        let many = "bad\n".repeat(MAX_TRACKED_FAILURES + 5);
        let report = validate(&many);
        // THEN retained failures stop at the cap and truncation is flagged
        assert_eq!(report.failures.len(), MAX_TRACKED_FAILURES);
        assert!(report.failures_truncated);
        // AND every line was still counted invalid
        assert_eq!(report.invalid_entries, MAX_TRACKED_FAILURES + 5);
    }

    #[test]
    fn empty_file_is_not_a_geofeed() {
        // GIVEN an empty file
        let report = validate("");
        // THEN there are no valid entries
        assert!(!report.is_geofeed());
        assert_eq!(report.valid_entries, 0);
    }

    #[test]
    fn html_error_page_is_not_a_geofeed() {
        // GIVEN an HTML error body served in place of a feed
        let report = validate("<html><body><h1>404 Not Found</h1></body></html>\n");
        // THEN it has no valid entries and the prefix field is flagged
        assert!(!report.is_geofeed());
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures[0].field, "ip_prefix");
        assert_eq!(report.failures[0].line, 1);
    }

    #[test]
    fn bad_prefix_is_reported_with_name_and_value() {
        // GIVEN a line whose prefix is not a valid address/CIDR
        let report = validate("not-an-ip,US,US-CA,,\n");
        // THEN the ip_prefix field failure carries the offending value
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.valid_entries, 0);
        assert_eq!(
            report.failures,
            vec![FieldFailure {
                line: 1,
                field: "ip_prefix",
                value: "not-an-ip".to_string(),
            }]
        );
    }

    #[test]
    fn bad_alpha2code_is_reported() {
        // GIVEN a valid prefix but a three-letter country code
        let report = validate("192.0.2.1,USA,,,\n");
        // THEN the alpha2code field is flagged with its value
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures[0].field, "alpha2code");
        assert_eq!(report.failures[0].value, "USA");
    }

    #[test]
    fn bad_region_is_reported() {
        // GIVEN a valid prefix + alpha2 but a malformed region
        let report = validate("192.0.2.1,US,NOTAREGION,,\n");
        // THEN the region field is flagged
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures[0].field, "region");
        assert_eq!(report.failures[0].value, "NOTAREGION");
    }

    #[test]
    fn one_line_can_yield_multiple_field_failures() {
        // GIVEN a line with a bad prefix AND a bad region
        let report = validate("bogus,US,NOPE,,\n");
        // THEN both fields are reported on the same line
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures.len(), 2);
        assert_eq!(report.failures[0].field, "ip_prefix");
        assert_eq!(report.failures[1].field, "region");
        assert!(report.failures.iter().all(|f| f.line == 1));
    }

    #[test]
    fn mixed_feed_keeps_valid_and_flags_invalid_with_line_numbers() {
        // GIVEN a feed with one good line then one bad line
        let report = validate("192.0.2.0/24,US,,,\nbad-line,XX,,,\n");
        // THEN the file IS a geofeed (one valid entry) but the bad line's
        // fields are still reported with the correct line number
        assert!(report.is_geofeed());
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures[0].line, 2);
        assert_eq!(report.failures[0].field, "ip_prefix");
    }

    #[test]
    fn empty_optional_fields_are_valid() {
        // GIVEN a prefix-only entry and an all-empty-optional entry
        let report = validate("203.0.113.0/24,,,,\n2001:db8:1::/48,,,,\n");
        // THEN both are valid (RFC 8805 §2.1.2)
        assert_eq!(report.valid_entries, 2);
        assert!(report.failures.is_empty());
    }

    #[test]
    fn extra_fields_beyond_five_are_ignored() {
        // GIVEN an entry with extra trailing fields
        let report = validate("192.0.2.1,US,US-CA,City,12345,extra,more\n");
        // THEN it is still valid (RFC 8805 §2.1.3: ignore unknown fields)
        assert_eq!(report.valid_entries, 1);
        assert!(report.failures.is_empty());
    }

    #[test]
    fn quoted_field_with_comma_parses() {
        // GIVEN a city name quoted to contain a comma
        let report = validate("192.0.2.1,US,US-NY,\"New York, NY\",\n");
        // THEN the line parses and is valid
        assert_eq!(report.valid_entries, 1);
        assert!(report.failures.is_empty());
    }

    #[test]
    fn unbalanced_quote_is_invalid() {
        // GIVEN a line with an unterminated quote (the csv reader folds the
        // remainder into the last field rather than erroring)
        let report = validate("192.0.2.1,US,\"unterminated,,\n");
        // THEN the line is still counted invalid and a field is flagged
        assert_eq!(report.invalid_entries, 1);
        assert!(!report.is_geofeed());
        assert!(!report.failures.is_empty());
    }

    #[test]
    fn values_are_truncated_for_logging() {
        // GIVEN an offending value far longer than the sample limit
        let long = "x".repeat(VALUE_SAMPLE_LIMIT + 50);
        let report = validate(&format!("{long},US,,,\n"));
        // THEN the captured value is capped at the sample limit
        assert_eq!(report.failures[0].value.chars().count(), VALUE_SAMPLE_LIMIT);
    }

    #[test]
    fn alpha2_accepts_lowercase_and_rejects_wrong_length() {
        // GIVEN lowercase (valid) and wrong-length (invalid) codes
        let ok = validate("192.0.2.1,us,,,\n");
        let bad = validate("192.0.2.1,U,,,\n");
        // THEN lowercase passes, single letter fails
        assert_eq!(ok.valid_entries, 1);
        assert_eq!(bad.invalid_entries, 1);
        assert_eq!(bad.failures[0].field, "alpha2code");
    }

    #[test]
    fn region_requires_dash_with_valid_alpha2_prefix() {
        // GIVEN a valid region and one whose prefix is not alpha2
        let ok = validate("192.0.2.1,US,US-CA,,\n");
        let bad = validate("192.0.2.1,US,USA-CA,,\n");
        // THEN the well-formed region passes and the malformed one fails
        assert_eq!(ok.valid_entries, 1);
        assert_eq!(bad.invalid_entries, 1);
        assert_eq!(bad.failures[0].field, "region");
    }

    #[test]
    fn entries_capture_parsed_prefix_and_fields() {
        // GIVEN a fully-populated valid line
        let report = validate("192.0.2.0/24,US,US-CA,Somewhere,12345\n");
        // THEN the entry carries the parsed network and every field
        assert_eq!(report.entries.len(), 1);
        let e = &report.entries[0];
        assert_eq!(e.line, 1);
        assert_eq!(e.prefix, "192.0.2.0/24".parse::<IpNet>().unwrap());
        assert_eq!(e.alpha2code, "US");
        assert_eq!(e.region, "US-CA");
        assert_eq!(e.city, "Somewhere");
        assert_eq!(e.postal_code, "12345");
    }

    #[test]
    fn bare_address_entry_is_a_host_route() {
        // GIVEN a bare (non-CIDR) address line
        let report = validate("192.0.2.5,US,,,\n");
        // THEN the stored prefix is a /32 host route
        assert_eq!(
            report.entries[0].prefix,
            "192.0.2.5/32".parse::<IpNet>().unwrap()
        );
    }

    #[test]
    fn entries_include_only_valid_lines() {
        // GIVEN a feed with a bad line between two good ones
        let report = validate("192.0.2.0/24,US,,,\nbad,XX,,,\n2001:db8::/32,DE,,,\n");
        // THEN only the two valid lines are projected, with their line numbers
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].line, 1);
        assert_eq!(report.entries[1].line, 3);
    }
}
