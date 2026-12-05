//! Pure, offline-testable logic shared by the NRO support binaries
//! (`nro-extended-stats` and `nro-enqueue`).
//!
//! The Number Resource Organization (NRO) publishes a combined **extended
//! statistics** file — the five RIR registries' delegated-resource records
//! merged into one pipe-delimited stream. Unlike the plain delegated-stats
//! format, the *extended* variant carries per-record integrity hashes and an
//! `e-stats` marker, and opens with an NRO serial record of the form
//! `2|nro|<date>|<serial>|<start-asn>|<date>|+0000`.
//!
//! This module holds only the pure pieces the binaries need: the canonical
//! source URL, the timestamped-filename builder, the payload sanity guard,
//! the per-line record classifiers, and the latest-file picker. All network,
//! filesystem and queue work lives in [`crate::cli`] and [`crate::nro_queue`];
//! keeping the logic here means it is testable without touching the network,
//! disk or a queue.
//!
//! Design notes:
//! - The download timestamp is rendered in a **compact, filesystem-safe**
//!   RFC 3339 / ISO 8601 basic form (`%Y%m%dT%H%M%SZ`, e.g.
//!   `20261108T120500Z`). Full RFC 3339 with `:` colons is legal on Linux
//!   but breaks on Windows and trips a few tools, so the colon-free spelling is
//!   used for the on-disk name while still being unambiguously UTC (`Z`).
//! - The sanity guard checks only the *first* line (the NRO serial record)
//!   rather than parsing the whole ~57 MB stream, mirroring the PSL module's
//!   "refuse a malformed payload" philosophy at O(1) cost.
//! - The record classifiers key off the pipe-delimited fields: the serial
//!   record starts with `2|nro|`, aggregate summary records end with the
//!   `summary` marker, IANA reserved records lead with the `iana` registry,
//!   and AS-number records carry `asn`/`autnum` in the type field.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDate, Utc};
use db::results::Registry;
use ipnet::IpNet;
use thiserror::Error;

/// Canonical source of the NRO extended (combined) delegated-stats file.
pub const NRO_EXTENDED_STATS_URL: &str =
    "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats";

/// Base name of the upstream file, before the download timestamp is appended.
pub const NRO_BASE_NAME: &str = "nro-delegated-stats";

/// `strftime` pattern for the compact, filesystem-safe UTC timestamp used in
/// the output file name (no `:` colons).
pub const STAMP_FORMAT: &str = "%Y%m%dT%H%M%SZ";

/// Prefix of the NRO serial record that opens a valid extended-stats file.
const NRO_SERIAL_PREFIX: &str = "2|nro|";

/// Errors produced while validating the downloaded payload.
#[derive(Debug, Error)]
pub enum NroError {
    /// The downloaded file was empty, so there is nothing to validate.
    #[error("downloaded payload is empty")]
    EmptyPayload,
    /// The first line was present but is not the expected NRO serial record.
    #[error("payload does not look like NRO extended stats (first line: {0:?})")]
    UnexpectedFormat(String),
    /// No `<base>-<stamp>` stats file was found in the work directory, or an
    /// explicit `--stats-file` path does not exist.
    #[error("NRO stats file not found: {}", .0.display())]
    NoStatsFile(PathBuf),
    /// Reading the stats stream failed.
    #[error("read error: {0}")]
    Read(#[from] std::io::Error),
    /// A database queue operation failed.
    #[error("queue error: {0}")]
    Queue(#[from] db::DbError),
}

/// Build the timestamped file name: `<base>-<stamp>`.
///
/// The stamp is the compact UTC form from [`STAMP_FORMAT`], so
/// `("nro-delegated-stats", 2026-11-08T12:05:00Z)` yields
/// `nro-delegated-stats-20261108T120500Z`.
pub fn timestamped_filename(base: &str, when: DateTime<Utc>) -> String {
    format!("{base}-{}", when.format(STAMP_FORMAT))
}

/// Resolve the default output path: `work_dir/<base>-<stamp>`.
pub fn default_output_path(work_dir: &Path, base: &str, when: DateTime<Utc>) -> PathBuf {
    work_dir.join(timestamped_filename(base, when))
}

/// Whether `first_line` looks like the NRO serial record that opens a valid
/// extended-stats file (i.e. starts with `2|nro|`).
pub fn looks_like_nro_extended_stats(first_line: &str) -> bool {
    first_line.starts_with(NRO_SERIAL_PREFIX)
}

/// Validate the first line of a downloaded payload.
///
/// Returns [`NroError::EmptyPayload`] for an empty line and
/// [`NroError::UnexpectedFormat`] for a non-empty line that is not the NRO
/// serial record, so a truncated or wrong download never masquerades as a
/// valid artifact.
pub fn validate_first_line(first_line: &str) -> Result<(), NroError> {
    if first_line.is_empty() {
        return Err(NroError::EmptyPayload);
    }
    if !looks_like_nro_extended_stats(first_line) {
        // Truncate the captured sample so a pathological first line can never
        // balloon the error message printed to stderr.
        let sample: String = first_line.chars().take(120).collect();
        return Err(NroError::UnexpectedFormat(sample));
    }
    Ok(())
}

/// Whether `line` is the NRO serial record that opens the file.
pub fn is_serial_line(line: &str) -> bool {
    line.starts_with(NRO_SERIAL_PREFIX)
}

/// Whether `line` is an NRO aggregate summary record (last field `summary`).
pub fn is_summary_line(line: &str) -> bool {
    line.rsplit('|').next() == Some("summary")
}

/// Whether `line` is an IANA reserved-resource record (first field `iana`).
pub fn is_iana_line(line: &str) -> bool {
    line.split('|').next() == Some("iana")
}

/// The type-field tokens that denote an AS-number record: `asn` in the shared
/// format, `autnum` in RIPE's spelling.
///
/// Shared by [`is_asn_line`] and [`parse_delegation_line`] so the queue's skip
/// and the store's parser can never disagree about what an AS number is.
fn type_is_asn(type_field: &str) -> bool {
    matches!(type_field, "asn" | "autnum")
}

/// Whether `line` is an AS-number delegation record (type field `asn` or the
/// RIPE `autnum` spelling).
///
/// AS numbers are not IP resources, so the RDAP dequeue pipeline has nothing to
/// query for them: [`crate::nro_queue`] uses this to keep them out of the queue
/// entirely. The records themselves are not lost — `nro-extended-stats` stores
/// every one of them in `nro_asn_allocations` via [`parse_delegation_line`].
///
/// A line with fewer than three fields is not an ASN record.
pub fn is_asn_line(line: &str) -> bool {
    line.split('|').nth(2).is_some_and(type_is_asn)
}

/// Whether a line is not a per-RIR delegation entry: the serial record, the
/// aggregate summary records, or the IANA reserved records. Everything else
/// is a delegation record.
///
/// **ASN records are deliberately *not* skipped here.** This predicate is shared
/// with [`parse_delegation_line`], which `nro_store` uses to populate
/// `nro_asn_allocations` — adding ASN to it would silently empty that table.
/// Queue callers that must exclude AS numbers use [`is_asn_line`] on top of this.
pub fn should_skip_line(line: &str) -> bool {
    is_serial_line(line) || is_summary_line(line) || is_iana_line(line)
}

/// Pick the latest stats file name among `names` for the given `base`.
///
/// A candidate starts with `<base>-` and does not end in `.part` (the
/// download binary's staging files). Because the timestamp stamp is fixed
/// width and zero-padded, the lexicographic maximum is the most recent.
pub fn latest_stats_file<'a>(names: impl Iterator<Item = &'a str>, base: &str) -> Option<&'a str> {
    let prefix = format!("{base}-");
    names
        .filter(|name| name.starts_with(&prefix) && !name.ends_with(".part"))
        .max()
}

/// The NRO serial (field 3) of the opening serial record, if present and
/// non-empty. Used as the snapshot provenance stamp on persisted rows.
pub fn serial_of(line: &str) -> Option<&str> {
    if is_serial_line(line) {
        line.split('|').nth(3).filter(|s| !s.is_empty())
    } else {
        None
    }
}

/// A parsed delegation record from the extended-stats stream, ready to persist.
///
/// An IP record carries one or more **exact CIDR blocks** (`nets`): a CIDR-aligned
/// IPv4 record yields one, a non-CIDR IPv4 record is decomposed into its canonical
/// blocks (all sharing the original `record_count`), and an IPv6 record yields one
/// block from its prefix length. An ASN record carries an inclusive
/// `[start, end]` range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationRecord {
    /// An IPv4 or IPv6 delegation.
    Ip {
        /// The RIR registry (org identity part 1).
        registry: Registry,
        /// ISO 3166 country code, `None` when empty in the file.
        cc: Option<String>,
        /// The exact CIDR block(s) covering this record's range.
        nets: Vec<IpNet>,
        /// Allocation/assignment date, `None` for `00000000` / empty.
        record_date: Option<NaiveDate>,
        /// Record status (`assigned` / `available` / `reserved` / …).
        status: String,
        /// The holder's in-series id (org identity part 2), `None` when absent.
        reg_id: Option<String>,
        /// Original IPv4 host count (ties decomposed blocks to one record);
        /// `None` for IPv6.
        record_count: Option<i64>,
    },
    /// An ASN delegation.
    Asn {
        /// The RIR registry (org identity part 1).
        registry: Registry,
        /// ISO 3166 country code, `None` when empty in the file.
        cc: Option<String>,
        /// First AS number in the range.
        start: i64,
        /// Last AS number in the range (`start + count - 1`).
        end: i64,
        /// Allocation/assignment date, `None` for `00000000` / empty.
        record_date: Option<NaiveDate>,
        /// Record status.
        status: String,
        /// The holder's in-series id (org identity part 2), `None` when absent.
        reg_id: Option<String>,
    },
}

/// Parse one delegation line into a [`DelegationRecord`].
///
/// Returns `None` for a line that is not a persistable delegation record: the
/// serial / summary / IANA-reserved records (via [`should_skip_line`]), a line
/// with too few fields, an unknown registry, an unparseable address / AS /
/// prefix, or a non-positive count. The caller treats `None` as "nothing to
/// store" — the line may still have been enqueued as a queue payload elsewhere.
///
/// Field layout (extended stats): `registry|cc|type|start|value|date|status|reg-id[|…]`.
pub fn parse_delegation_line(line: &str) -> Option<DelegationRecord> {
    if should_skip_line(line) {
        return None;
    }
    let f: Vec<&str> = line.split('|').collect();
    // Need at least through the reg-id field (index 7).
    if f.len() < 8 {
        return None;
    }
    let registry = f[0].parse::<Registry>().ok()?;
    let cc = non_empty(f[1]);
    let record_date = parse_record_date(f[5]);
    let status = f[6].to_string();
    let reg_id = non_empty(f[7]);

    match f[2] {
        "ipv4" => {
            let start: Ipv4Addr = f[3].parse().ok()?;
            let count: u32 = f[4].parse().ok()?;
            if count == 0 {
                return None;
            }
            let nets = decompose_v4(start, count);
            if nets.is_empty() {
                return None;
            }
            Some(DelegationRecord::Ip {
                registry,
                cc,
                nets,
                record_date,
                status,
                reg_id,
                record_count: Some(i64::from(count)),
            })
        }
        "ipv6" => {
            let start: Ipv6Addr = f[3].parse().ok()?;
            let prefix: u8 = f[4].parse().ok()?;
            // `trunc()` clears any host bits so two spellings of the same block
            // collapse to one UNIQUE `network` row.
            let net = IpNet::new(IpAddr::V6(start), prefix).ok()?.trunc();
            Some(DelegationRecord::Ip {
                registry,
                cc,
                nets: vec![net],
                record_date,
                status,
                reg_id,
                record_count: None,
            })
        }
        t if type_is_asn(t) => {
            let start: i64 = f[3].parse().ok()?;
            let count: i64 = f[4].parse().ok()?;
            // AS numbers are non-negative; reject a negative start rather than
            // persisting an invalid range.
            if start < 0 || count <= 0 {
                return None;
            }
            let end = start.checked_add(count - 1)?;
            Some(DelegationRecord::Asn {
                registry,
                cc,
                start,
                end,
                record_date,
                status,
                reg_id,
            })
        }
        _ => None,
    }
}

/// Decompose an IPv4 `[start, start + count - 1]` range into canonical CIDR
/// blocks.
///
/// A non-CIDR range (count not a power of two, or start not aligned to it) is
/// split greedily: at each cursor take the largest power-of-two block that is
/// both address-aligned and fits the remaining span. CIDR-aligned input yields a
/// single block. Returns an empty `Vec` if the range would spill past the end of
/// the IPv4 space (a malformed record).
fn decompose_v4(start: Ipv4Addr, count: u32) -> Vec<IpNet> {
    // A zero-count range is empty; guard so the `end` subtraction below is safe.
    if count == 0 {
        return Vec::new();
    }
    let start_u = u32::from(start) as u64;
    let end = start_u + u64::from(count) - 1;
    // Guard against a range that runs off the end of the IPv4 address space.
    if end >= 1 << 32 {
        return Vec::new();
    }
    let mut cur = start_u;
    // The greedy split yields at most ~64 blocks; pre-size to avoid realloc.
    let mut out = Vec::with_capacity(32);
    while cur <= end {
        let remaining = end - cur + 1;
        // Largest power-of-two block aligned at `cur` (32 when cur == 0).
        let align_bits = if cur == 0 {
            32
        } else {
            u32::trailing_zeros(cur as u32)
        };
        // Largest power-of-two that fits the remaining span: floor(log2).
        let size_bits = 63 - remaining.leading_zeros();
        let bits = align_bits.min(size_bits).min(32);
        let size = 1u64 << bits;
        // `bits <= 32` and `cur < 2^32`, so the prefix is in [0, 32] and the
        // construction cannot fail.
        let net = ipnet::Ipv4Net::new(Ipv4Addr::from(cur as u32), (32 - bits) as u8)
            .expect("bits <= 32 => prefix in [0, 32]; construction cannot fail");
        out.push(net.into());
        cur += size;
    }
    out
}

/// Parse the `YYYYMMDD` date field, mapping the empty / `00000000` sentinels to
/// `None` (the spec allows records with no known date).
fn parse_record_date(s: &str) -> Option<NaiveDate> {
    if s.is_empty() || s == "00000000" {
        return None;
    }
    NaiveDate::parse_from_str(s, "%Y%m%d").ok()
}

/// Map an empty string to `None` so absent fields aren't stored as `""`.
fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    /// A fixed UTC instant (2026-11-08T12:05:00Z) for deterministic names.
    fn fixed_time() -> DateTime<Utc> {
        NaiveDate::from_ymd_opt(2026, 11, 8)
            .expect("valid date")
            .and_hms_opt(12, 5, 0)
            .expect("valid time")
            .and_utc()
    }

    #[test]
    fn timestamped_filename_uses_compact_stamp() {
        // GIVEN a base name and a fixed UTC instant
        let when = fixed_time();
        // WHEN the timestamped file name is built
        let name = timestamped_filename(NRO_BASE_NAME, when);
        // THEN it is `<base>-<compact stamp>` with no colons
        assert_eq!(name, "nro-delegated-stats-20261108T120500Z");
        assert!(
            !name.contains(':'),
            "file name must be filesystem-safe (no colons)"
        );
    }

    #[test]
    fn default_output_path_joins_dir_and_name() {
        // GIVEN a work directory and a fixed instant
        let when = fixed_time();
        // WHEN the default output path is resolved
        let path = default_output_path(Path::new("work"), NRO_BASE_NAME, when);
        // THEN it is `work/<base>-<stamp>`
        assert_eq!(
            path,
            PathBuf::from("work").join("nro-delegated-stats-20261108T120500Z")
        );
    }

    #[test]
    fn guard_accepts_the_nro_serial_line() {
        // GIVEN the real NRO serial record
        let line = "2|nro|20261108|775178|19821213|20261108|+0000";
        // WHEN validated
        // THEN it passes
        assert!(looks_like_nro_extended_stats(line));
        assert!(validate_first_line(line).is_ok());
    }

    #[test]
    fn guard_rejects_a_data_record_as_first_line() {
        // GIVEN a non-serial data record (a real ARIN line)
        let line = "arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c|e-stats";
        // WHEN validated
        // THEN it reports the unexpected format
        assert!(!looks_like_nro_extended_stats(line));
        assert!(matches!(
            validate_first_line(line),
            Err(NroError::UnexpectedFormat(_))
        ));
    }

    #[test]
    fn guard_rejects_empty_payload() {
        // GIVEN an empty first line
        // WHEN validated
        // THEN it reports the empty payload
        assert!(matches!(
            validate_first_line(""),
            Err(NroError::EmptyPayload)
        ));
    }

    #[test]
    fn classifies_each_record_type() {
        // GIVEN one line of each kind from the real file
        let serial = "2|nro|20261108|775178|19821213|20261108|+0000";
        let summary = "nro|*|asn|*|117676|summary";
        let iana = "iana|ZZ|asn|0|1|20140311|reserved|ietf|iana";
        let rir = "arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c|e-stats";
        // WHEN each classifier runs
        // THEN each line is recognised by exactly its own category
        assert!(is_serial_line(serial));
        assert!(is_summary_line(summary));
        assert!(is_iana_line(iana));
        assert!(!is_serial_line(rir) && !is_summary_line(rir) && !is_iana_line(rir));
        // A pipe-less line's only field is the whole line, so a bare
        // `summary` / `iana` classifies by that field.
        assert!(is_summary_line("summary"));
        assert!(is_iana_line("iana"));
    }

    #[test]
    fn should_skip_covers_serial_summary_and_iana_only() {
        // GIVEN the four record kinds
        // WHEN deciding whether to skip
        // THEN only the RIR delegation entry is kept
        assert!(should_skip_line(
            "2|nro|20261108|775178|19821213|20261108|+0000"
        ));
        assert!(should_skip_line("nro|*|ipv6|*|386083|summary"));
        assert!(should_skip_line(
            "iana|ZZ|asn|112|1|20140311|reserved|ietf|iana"
        ));
        assert!(!should_skip_line(
            "ripencc|EU|asn|7|1|19930901|assigned|8c44e083-7a7a-4853-a906-c7ca5b1167d9|e-stats"
        ));
    }

    #[test]
    fn is_asn_line_recognises_both_asn_spellings() {
        // GIVEN an ASN delegation under each spelling, and IP delegations
        // WHEN classified as AS-number records
        // THEN both ASN spellings match and neither IP type does
        assert!(is_asn_line(
            "arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c|e-stats"
        ));
        assert!(is_asn_line(
            "ripencc|EU|autnum|7|1|19930901|assigned|8c44e083-7a7a-4853-a906-c7ca5b1167d9|e-stats"
        ));
        assert!(!is_asn_line(
            "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A91872ED|e-stats"
        ));
        assert!(!is_asn_line(
            "ripencc|DE|ipv6|2001:db8::|32|20100101|assigned|abc|e-stats"
        ));
    }

    #[test]
    fn is_asn_line_is_type_field_only() {
        // GIVEN lines too short to carry a type field, and lines whose `asn`
        // text sits somewhere other than the type field
        // WHEN classified
        // THEN only a type field of `asn`/`autnum` counts
        assert!(!is_asn_line("arin|US"));
        assert!(!is_asn_line("arin"));
        assert!(!is_asn_line(""));
        // The minimal true case: exactly three fields, the third being the type.
        assert!(is_asn_line("arin|US|asn"));
        assert!(is_asn_line("ripencc|EU|autnum"));
        // `asn` as the registry or the country is not an AS-number record.
        assert!(!is_asn_line(
            "asn|US|ipv4|1.0.0.0|256|20110811|assigned|x|e-stats"
        ));
        assert!(!is_asn_line(
            "arin|asn|ipv4|1.0.0.0|256|20110811|assigned|x|e-stats"
        ));
    }

    #[test]
    fn asn_records_are_not_skipped_by_should_skip_line() {
        // GIVEN a per-RIR ASN delegation record
        let asn = "arin|US|asn|1|1|20010920|assigned|e5e3b9c13678dfc483fb1f819d70883c|e-stats";
        // WHEN checked against the shared skip predicate
        // THEN it is NOT skipped — `nro_store` still has to parse it into
        // `nro_asn_allocations`, so the queue's ASN exclusion lives in
        // `is_asn_line`, not here.
        assert!(!should_skip_line(asn));
        assert!(is_asn_line(asn));
    }

    #[test]
    fn latest_stats_file_picks_max_and_ignores_staging() {
        // GIVEN a mix of stamped files, a staging `.part`, and unrelated names
        let names = [
            "nro-delegated-stats-20261108T120000Z",
            "nro-delegated-stats-20261108T145855Z",
            "nro-delegated-stats-20261107T090000Z",
            "nro-delegated-stats.4242.part",
            "icann_psl.txt",
        ];
        // WHEN the latest is picked for the NRO base name
        let latest = latest_stats_file(names.iter().copied(), NRO_BASE_NAME);
        // THEN the newest stamped file wins and the staging/unrelated names are
        // ignored
        assert_eq!(latest, Some("nro-delegated-stats-20261108T145855Z"));
    }

    #[test]
    fn latest_stats_file_returns_none_when_nothing_matches() {
        // GIVEN names with no matching prefix
        let names = ["icann_psl.txt", "rdap_tlds.txt"];
        // WHEN the latest is picked
        // THEN there is none
        assert_eq!(
            latest_stats_file(names.iter().copied(), NRO_BASE_NAME),
            None
        );
    }

    #[test]
    fn serial_of_extracts_the_nro_serial() {
        // GIVEN the opening serial record
        let line = "2|nro|20261108|775178|19821213|20261108|+0000";
        // WHEN the serial is read
        // THEN it is field 3
        assert_eq!(serial_of(line), Some("775178"));
        // AND a non-serial line yields None
        assert_eq!(
            serial_of("arin|US|asn|1|1|20010920|assigned|x|e-stats"),
            None
        );
    }

    #[test]
    fn parses_an_exact_cidr_ipv4_record() {
        // GIVEN a CIDR-aligned IPv4 delegation
        let line = "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A91872ED|e-stats";
        // WHEN parsed
        let rec = parse_delegation_line(line).expect("parses");
        // THEN it is a single /24 with the org id, date and count preserved
        match rec {
            DelegationRecord::Ip {
                registry,
                cc,
                nets,
                record_date,
                status,
                reg_id,
                record_count,
            } => {
                assert_eq!(registry, Registry::Apnic);
                assert_eq!(cc.as_deref(), Some("AU"));
                assert_eq!(nets, vec!["1.0.0.0/24".parse::<IpNet>().unwrap()]);
                assert_eq!(record_date, NaiveDate::from_ymd_opt(2011, 8, 11));
                assert_eq!(status, "assigned");
                assert_eq!(reg_id.as_deref(), Some("A91872ED"));
                assert_eq!(record_count, Some(256));
            }
            other => panic!("expected Ip, got {other:?}"),
        }
    }

    #[test]
    fn parses_an_ipv6_record_from_its_prefix_length() {
        // GIVEN an IPv6 delegation whose value is the prefix length
        let line = "ripencc|DE|ipv6|2001:db8::|32|20100101|assigned|abc|e-stats";
        // WHEN parsed
        let rec = parse_delegation_line(line).expect("parses");
        // THEN it is a single /32 with no host count (v6 size is the prefix)
        match rec {
            DelegationRecord::Ip {
                registry,
                nets,
                record_count,
                reg_id,
                ..
            } => {
                assert_eq!(registry, Registry::Ripencc);
                assert_eq!(nets, vec!["2001:db8::/32".parse::<IpNet>().unwrap()]);
                assert_eq!(record_count, None);
                assert_eq!(reg_id.as_deref(), Some("abc"));
            }
            other => panic!("expected Ip, got {other:?}"),
        }
    }

    #[test]
    fn decomposes_a_non_cidr_ipv4_record_into_canonical_blocks() {
        // GIVEN a non-CIDR IPv4 record (196608 = 0.75 * 2^18, not a power of two)
        let line = "ripencc|US|ipv4|13.120.0.0|196608|19860425|assigned|f081bfa0|e-stats";
        // WHEN parsed
        let rec = parse_delegation_line(line).expect("parses");
        match rec {
            DelegationRecord::Ip {
                nets, record_count, ..
            } => {
                // THEN the blocks are canonical CIDRs that tile the original range
                let start = u32::from(Ipv4Addr::new(13, 120, 0, 0));
                let end = start + 196608 - 1;
                // first block is the largest aligned block that fits the span
                // (13.120.0.0 is /19-aligned but only 196608 = 0x30000 remains,
                // so the greedy block is /15 = 131072)
                assert_eq!(nets[0], "13.120.0.0/15".parse::<IpNet>().unwrap());
                // the blocks cover exactly [start, end] with no gaps or overlaps
                let mut cursor = start;
                for net in &nets {
                    let IpAddr::V4(net_start) = net.network() else {
                        panic!("block {net} should be v4");
                    };
                    let IpAddr::V4(net_end) = net.broadcast() else {
                        panic!("block {net} should be v4");
                    };
                    assert_eq!(
                        u32::from(net_start),
                        cursor,
                        "block {net} should start at {cursor}"
                    );
                    cursor = u32::from(net_end) + 1;
                }
                assert_eq!(cursor, end + 1);
                // AND the original count is preserved on every block
                assert_eq!(record_count, Some(196608));
            }
            other => panic!("expected Ip, got {other:?}"),
        }
    }

    #[test]
    fn parses_an_asn_range() {
        // GIVEN an ASN delegation with a multi-AS count
        let line = "arin|US|asn|306|66|19890630|assigned|45fe880b|e-stats";
        // WHEN parsed
        let rec = parse_delegation_line(line).expect("parses");
        // THEN the range is [306, 371]
        match rec {
            DelegationRecord::Asn {
                registry,
                start,
                end,
                reg_id,
                ..
            } => {
                assert_eq!(registry, Registry::Arin);
                assert_eq!(start, 306);
                assert_eq!(end, 371);
                assert_eq!(reg_id.as_deref(), Some("45fe880b"));
            }
            other => panic!("expected Asn, got {other:?}"),
        }
    }

    #[test]
    fn autnum_is_treated_as_an_asn() {
        // GIVEN the RIPE `autnum` spelling
        let line = "ripencc|EU|autnum|7|1|19930901|assigned|x|e-stats";
        // WHEN parsed
        let rec = parse_delegation_line(line).expect("parses");
        // THEN it is an ASN range of one
        match rec {
            DelegationRecord::Asn { start, end, .. } => {
                assert_eq!((start, end), (7, 7));
            }
            other => panic!("expected Asn, got {other:?}"),
        }
    }

    #[test]
    fn parser_skips_non_delegation_and_malformed_lines() {
        // GIVEN the serial / summary / iana records and malformed data lines
        let skip = [
            "2|nro|20261108|775178|19821213|20261108|+0000",
            "nro|*|ipv4|*|271419|summary",
            "iana|ZZ|ipv4|0.0.0.0|16777216|19810901|reserved|ietf|iana",
            "arin|US|ipv4",
            "arin|US|ipv4|not-an-ip|24|20010101|assigned|x|e-stats",
            "arin|US|ipv4|1.0.0.0|0|20010101|assigned|x|e-stats",
            "badreg|US|ipv4|1.0.0.0|256|20010101|assigned|x|e-stats",
            "arin|US|ipv4|1.0.0.0|256|20010101|assigned",
        ];
        // WHEN each is parsed
        // THEN none yields a record
        for line in skip {
            assert_eq!(
                parse_delegation_line(line),
                None,
                "line {line:?} should be skipped"
            );
        }
    }

    #[test]
    fn empty_reg_id_parses_as_none_org() {
        // GIVEN a reserved record with an empty reg-id field
        let line = "apnic||ipv4|203.0.113.0|256||reserved||e-stats";
        // WHEN parsed
        let rec = parse_delegation_line(line).expect("parses");
        // THEN cc, date and reg_id are all None
        match rec {
            DelegationRecord::Ip {
                cc,
                record_date,
                status,
                reg_id,
                nets,
                ..
            } => {
                assert_eq!(cc, None);
                assert_eq!(record_date, None);
                assert_eq!(status, "reserved");
                assert_eq!(reg_id, None);
                assert_eq!(nets, vec!["203.0.113.0/24".parse::<IpNet>().unwrap()]);
            }
            other => panic!("expected Ip, got {other:?}"),
        }
    }

    #[test]
    fn decompose_v4_rejects_a_range_spilling_past_the_address_space() {
        // GIVEN a count that would run past 255.255.255.255
        // WHEN decomposed
        let blocks = decompose_v4("255.255.255.0".parse().unwrap(), 1 << 16);
        // THEN nothing is produced (malformed record)
        assert!(blocks.is_empty());
    }

    #[test]
    fn decompose_v4_single_block_for_aligned_input() {
        // GIVEN an aligned /24
        // WHEN decomposed
        let blocks = decompose_v4("192.0.2.0".parse().unwrap(), 256);
        // THEN it is exactly one /24
        assert_eq!(blocks, vec!["192.0.2.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn decompose_v4_handles_the_zero_origin() {
        // GIVEN ranges starting at 0.0.0.0 (the `cur == 0` / align_bits = 32 path)
        // WHEN decomposed
        let one = decompose_v4("0.0.0.0".parse().unwrap(), 1);
        let block = decompose_v4("0.0.0.0".parse().unwrap(), 256);
        // THEN they are the expected canonical blocks
        assert_eq!(one, vec!["0.0.0.0/32".parse::<IpNet>().unwrap()]);
        assert_eq!(block, vec!["0.0.0.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn decompose_v4_empty_for_zero_count() {
        // GIVEN a zero-count range (the guard keeps the subtraction from underflowing)
        // WHEN decomposed at a non-zero start
        // THEN nothing is produced
        assert!(decompose_v4("10.0.0.0".parse().unwrap(), 0).is_empty());
    }

    #[test]
    fn ipv6_host_bits_are_canonicalised_away() {
        // GIVEN an IPv6 record whose start carries host bits above the prefix
        let line = "ripencc|DE|ipv6|2001:db8::1|32|20100101|assigned|x|e-stats";
        // WHEN parsed
        let rec = parse_delegation_line(line).expect("parses");
        match rec {
            DelegationRecord::Ip { nets, .. } => {
                // THEN the stored block is the masked network, not the host address
                assert_eq!(nets, vec!["2001:db8::/32".parse::<IpNet>().unwrap()]);
            }
            other => panic!("expected Ip, got {other:?}"),
        }
    }

    #[test]
    fn ipv6_prefix_over_128_is_rejected() {
        // GIVEN an IPv6 record with an impossible prefix length
        let line = "ripencc|DE|ipv6|2001:db8::|129|20100101|assigned|x|e-stats";
        // WHEN parsed
        // THEN it is rejected
        assert_eq!(parse_delegation_line(line), None);
    }

    #[test]
    fn asn_negative_start_is_rejected() {
        // GIVEN an ASN record with a negative start
        let line = "arin|US|asn|-5|1|20200102|assigned|x|e-stats";
        // WHEN parsed
        // THEN it is rejected (AS numbers are non-negative)
        assert_eq!(parse_delegation_line(line), None);
    }

    #[test]
    fn asn_range_overflow_is_rejected() {
        // GIVEN an ASN start so large that start + count - 1 overflows i64
        let line = "arin|US|asn|9223372036854775807|2|20200102|assigned|x|e-stats";
        // WHEN parsed
        // THEN the checked add rejects it rather than wrapping
        assert_eq!(parse_delegation_line(line), None);
    }

    /// RAII guard that removes a temp directory on drop (including on panic),
    /// so `--ignored` network runs are self-cleaning.
    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[ignore = "hits the network; run explicitly with `cargo test -p task-bin -- --ignored`"]
    fn downloads_and_validates_the_real_extended_stats() {
        // GIVEN a uniquely-named temp output dir and the live NRO extended stats
        let dir = TempDir(std::env::temp_dir().join(format!(
            "task-bin-nro-stats-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        )));
        let path = default_output_path(&dir.0, NRO_BASE_NAME, Utc::now());
        let client =
            crate::cli::http_client(std::time::Duration::from_secs(300)).expect("build client");
        // WHEN the file is streamed to disk
        let bytes =
            crate::cli::download_to_file(&client, NRO_EXTENDED_STATS_URL, &path).expect("download");
        // THEN a plausibly large file exists and its serial line validates
        assert!(bytes > 1_000_000, "expected > 1 MB, got {bytes}");
        let first = crate::cli::read_first_line(&path).expect("read first line");
        validate_first_line(&first).expect("serial line validates");
    }
}
