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
//! - RPKI signature: comment lines are additionally scanned for the RFC 9632 §5
//!   authenticator block (`# RPKI Signature:` … `# End Signature:`). A
//!   well-formed block is captured on [`GeofeedReport::signature`] and never
//!   affects the entry counts.
//! - Each remaining line is RFC 4180 CSV of the form
//!   `ip_prefix,alpha2code,region,city,postal_code`.
//!   - Every field is trimmed of leading and trailing whitespace before it is
//!     validated or stored, so the rule and the persisted value see the same
//!     bytes. The trim is Unicode `str::trim`, so a stray non-breaking space
//!     reads as absent too. It runs after CSV unquoting, so a quoted
//!     `"  City  "` is trimmed as well — quoting cannot preserve edge
//!     whitespace.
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
//! ## Recoverable errors
//!
//! Many feeds fail the strict rules on typos whose intent is unambiguous. A
//! line that fails strict validation gets one **repair pass** ([`recover_fields`]);
//! if the repaired line then passes the *same* strict rules, it is accepted as
//! a **recovered** entry — counted in [`GeofeedReport::recovered_entries`]
//! (a subset of `valid_entries`) and recorded in
//! [`GeofeedReport::recoveries`] rather than in `failures`. The repaired
//! values are what get stored; the raw feed bytes stay on the result row for
//! audit. The repairs, in pipeline order:
//!
//! - **Whole-line dequote**: the row was wrapped in quotes as one CSV field
//!   (a spreadsheet-export artifact); the unescaped row string is re-parsed
//!   as CSV, recovering the individual fields.
//! - **Region `_` for `-`**: `US_CA` → `US-CA`.
//! - **Bare subdivision region**: a two-letter region with a present, valid
//!   country is prefixed with it: `CA` under `US` → `US-CA`.
//! - **Region duplicates the country**: `US` under `US` is dropped (empty
//!   region) rather than fabricating the nonexistent `US-US` subdivision.
//!
//! Repairs compose (a dequoted line can also get its region fixed), but a
//! partial repair is never reported: if any unrecoverable failure remains
//! (e.g. a bad prefix), the line is dropped with its **original** failures,
//! exactly as if no repair had been tried.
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

/// Cap on the number of [`LineRecovery`]s retained in a report, mirroring
/// [`MAX_TRACKED_FAILURES`]'s defence against unbounded growth.
const MAX_TRACKED_RECOVERIES: usize = 20;

/// Opening marker of the RFC 9632 RPKI signature block, as it appears after the
/// leading `#` and whitespace are stripped (`# RPKI Signature: <start> - <end>`).
const SIG_OPEN: &str = "RPKI Signature:";

/// Closing marker of the RFC 9632 RPKI signature block (`# End Signature:
/// <start> - <end>`).
const SIG_CLOSE: &str = "End Signature:";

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

/// The kind of repair that turned a line failing strict RFC 8805 validation
/// into an accepted entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryKind {
    /// The whole line was wrapped in quotes (`"1.2.3.0/24,US,..."`), which
    /// CSV parses as one field; the outer quotes were stripped and the line
    /// re-parsed.
    LineDequoted,
    /// The region used `_` where `-` belongs (`US_CA` → `US-CA`).
    RegionUnderscoreSeparator,
    /// The region was a bare two-letter subdivision code; it was prefixed
    /// with the line's own country code (`CA` under `US` → `US-CA`).
    RegionCountryPrefixed,
    /// The region equalled the line's country code (`US` under `US`); it was
    /// dropped rather than fabricating the nonexistent `US-US` subdivision.
    RegionDroppedAsCountryDuplicate,
}

impl std::fmt::Display for RecoveryKind {
    /// Stable snake_case name for logs and counters.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::LineDequoted => "line_dequoted",
            Self::RegionUnderscoreSeparator => "region_underscore_separator",
            Self::RegionCountryPrefixed => "region_country_prefixed",
            Self::RegionDroppedAsCountryDuplicate => "region_dropped_as_country_duplicate",
        };
        f.write_str(name)
    }
}

/// A repair applied to a line that failed strict validation but was accepted
/// afterwards. Records what changed so the caller can log it and the raw
/// bytes stay auditable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineRecovery {
    /// 1-based line number within the feed.
    pub line: usize,
    /// What was repaired.
    pub kind: RecoveryKind,
    /// The offending raw value, truncated to [`VALUE_SAMPLE_LIMIT`] chars.
    pub from: String,
    /// The repaired value, truncated to [`VALUE_SAMPLE_LIMIT`] chars.
    pub to: String,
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
    /// Region field (field 2), as written (repaired if [`Self::repaired`]).
    pub region: String,
    /// City field (field 3), as written.
    pub city: String,
    /// Postal-code field (field 4), as written.
    pub postal_code: String,
    /// Whether the line needed a recoverable-error repair to be accepted
    /// (see [`RecoveryKind`]). Strict-valid lines are `false`.
    pub repaired: bool,
}

/// The RFC 9632 §5 RPKI authenticator extracted from a geofeed's trailing
/// comment block.
///
/// The block is bracketed by `# RPKI Signature: <start> - <end>` and
/// `# End Signature: <start> - <end>`, with the Base64 CMS blob wrapped across
/// the `#`-comment lines in between. Only a block whose declared range is
/// same-family and ordered (`start <= end`) and whose blob is non-empty is
/// captured; anything else is treated as absent. The closing marker's range is
/// not cross-checked against the opening range (extraction-only scope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpkiSignature {
    /// Declared start of the signed address range (from the opening marker).
    pub start: IpAddr,
    /// Declared end of the signed address range (from the opening marker).
    pub end: IpAddr,
    /// The raw comment text between the markers, `# ` prefixes stripped and
    /// lines concatenated. **Not validated as Base64**: a feed with stray
    /// non-Base64 comment lines inside the block yields a blob that cannot be
    /// decoded. The blob is bounded by the feed size (which is itself stored).
    pub base64: String,
    /// 1-based line of the opening `# RPKI Signature:` marker.
    pub start_line: usize,
    /// 1-based line of the closing `# End Signature:` marker.
    pub end_line: usize,
}

/// Outcome of validating a geofeed's bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeofeedReport {
    /// Lines that parsed and whose validated fields all passed, including
    /// those accepted after a recoverable-error repair (see
    /// [`Self::recovered_entries`]).
    pub valid_entries: usize,
    /// Lines that were neither blank nor comment but failed validation and
    /// could not be repaired.
    pub invalid_entries: usize,
    /// The valid lines, parsed for persistence (in file order).
    pub entries: Vec<ValidEntry>,
    /// The subset of `valid_entries` that needed a repair to pass the strict
    /// rules. The repaired values are what `entries` carries.
    pub recovered_entries: usize,
    /// Field-level failures encountered, in file order, capped at
    /// [`MAX_TRACKED_FAILURES`]. Recorded only for dropped lines — a
    /// recovered line's original failure surfaces as a [`LineRecovery`]
    /// instead.
    pub failures: Vec<FieldFailure>,
    /// `true` if more failures occurred than [`MAX_TRACKED_FAILURES`] (so
    /// `failures` is a truncated view).
    pub failures_truncated: bool,
    /// The repairs applied to accepted lines, in file order, capped at
    /// [`MAX_TRACKED_RECOVERIES`].
    pub recoveries: Vec<LineRecovery>,
    /// `true` if more repairs occurred than [`MAX_TRACKED_RECOVERIES`] (so
    /// `recoveries` is a truncated view).
    pub recoveries_truncated: bool,
    /// The RFC 9632 RPKI signature extracted from the trailing comment block,
    /// if the feed carried a well-formed one.
    pub signature: Option<RpkiSignature>,
}

impl GeofeedReport {
    /// Whether the bytes constitute a geofeed file: at least one valid entry.
    ///
    /// A file with zero valid entries (empty, only comments, or every line
    /// malformed) is *not* a geofeed and must not be stored. Recovered lines
    /// count, so a feed whose every line carries only repairable typos is
    /// still a geofeed.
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

    /// Record a line repair, bounding retained recoveries at
    /// [`MAX_TRACKED_RECOVERIES`] and flagging truncation beyond that.
    fn record_recovery(&mut self, recovery: LineRecovery) {
        if self.recoveries.len() < MAX_TRACKED_RECOVERIES {
            self.recoveries.push(recovery);
        } else {
            self.recoveries_truncated = true;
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
    let mut sig = SigState::default();

    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        // A line is a comment only when its first non-whitespace char is `#`
        // (RFC 8805 §2.1); a `#` inside a field is data, not a comment.
        let content = raw.trim();
        if content.is_empty() {
            continue;
        }
        if let Some(comment) = content.strip_prefix('#') {
            // Comments may carry the RFC 9632 RPKI signature block; every
            // comment line is fed to the extractor. Non-marker comments outside
            // a block are ignored; inside a block they are accumulated as the
            // signature blob (see `SigState`).
            sig.feed(comment.trim(), line);
            continue;
        }
        match parse_csv_line(content) {
            Some(fields) => validate_entry(line, content, &fields, &mut report),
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

    report.signature = sig.finish();
    Ok(report)
}

/// Accumulates the RFC 9632 RPKI signature block across comment lines.
///
/// A block is opened by a `# RPKI Signature:` marker, accumulates the following
/// `#`-comment lines as Base64, and is closed by a `# End Signature:` marker.
/// The block is captured only when it is well-formed: the opening range parses to
/// a same-family, ordered pair and at least one Base64 chunk was seen before the
/// closing marker. A second opening marker, a malformed range, an empty blob, or
/// an unclosed block all poison the state so nothing is reported.
#[derive(Default)]
struct SigState {
    /// `true` between the opening and closing markers.
    open: bool,
    /// `true` once an unrecoverable structural error is seen.
    malformed: bool,
    start: Option<IpAddr>,
    end: Option<IpAddr>,
    start_line: usize,
    base64: String,
    done: Option<RpkiSignature>,
}

impl SigState {
    /// Feed one comment line's body (the text after the leading `#`, trimmed).
    fn feed(&mut self, body: &str, line: usize) {
        // Once poisoned, the block can never recover.
        if self.malformed {
            return;
        }
        if let Some(rest) = body.strip_prefix(SIG_OPEN) {
            // Only one signature per file is supported (RFC 9632 §5).
            if self.open || self.done.is_some() {
                self.malformed = true;
                return;
            }
            match parse_sig_range(rest) {
                Some((s, e)) if same_family_ordered(s, e) => {
                    self.open = true;
                    self.start = Some(s);
                    self.end = Some(e);
                    self.start_line = line;
                }
                _ => self.malformed = true,
            }
        } else if body.starts_with(SIG_CLOSE) {
            if self.open {
                if let (Some(start), Some(end)) = (self.start, self.end) {
                    if self.base64.is_empty() {
                        self.malformed = true;
                    } else {
                        self.done = Some(RpkiSignature {
                            start,
                            end,
                            base64: std::mem::take(&mut self.base64),
                            start_line: self.start_line,
                            end_line: line,
                        });
                    }
                }
                self.open = false;
            }
            // A closing marker with no matching opening is just a comment.
        } else if self.open {
            // A `#` line inside the block is a Base64 chunk.
            self.base64.push_str(body);
        }
    }

    /// Consume the state, yielding the signature only if it completed cleanly.
    fn finish(self) -> Option<RpkiSignature> {
        if self.malformed || self.open {
            None
        } else {
            self.done
        }
    }
}

/// Parse the `<start> - <end>` range that follows a signature marker.
///
/// Splitting on `-` is safe because neither IPv4 nor IPv6 addresses contain a
/// hyphen (IPv6 uses `:`), so the first `-` is always the separator.
fn parse_sig_range(rest: &str) -> Option<(IpAddr, IpAddr)> {
    let (a, b) = rest.split_once('-')?;
    let start = a.trim().parse::<IpAddr>().ok()?;
    let end = b.trim().parse::<IpAddr>().ok()?;
    Some((start, end))
}

/// A range is usable only when both ends share an address family and
/// `start <= end`. Shared discipline between the signature extractor here and
/// the dequeue's `query_network`.
pub(crate) fn same_family_ordered(start: IpAddr, end: IpAddr) -> bool {
    start.is_ipv4() == end.is_ipv4() && start <= end
}

/// Validate one CSV record, folding the result into `report`.
///
/// Strict first; on failure a repair pass tries the known recoverable errors
/// (see [`recover_fields`]). A repaired line is accepted only when it passes
/// the *same* strict rules, and is counted in
/// [`GeofeedReport::recovered_entries`] with its repairs recorded. A line
/// that cannot be fully repaired is recorded with its **original** failures
/// — a partial repair is never reported, since the line is dropped anyway.
fn validate_entry(line: usize, content: &str, fields: &[String], report: &mut GeofeedReport) {
    match check_strict(line, fields) {
        Ok(entry) => {
            report.valid_entries += 1;
            report.entries.push(entry);
        }
        Err(original) => {
            if let Some((repaired, repairs)) = recover_fields(line, content, fields)
                && let Ok(mut entry) = check_strict(line, &repaired)
            {
                entry.repaired = true;
                report.valid_entries += 1;
                report.recovered_entries += 1;
                for recovery in repairs {
                    report.record_recovery(recovery);
                }
                report.entries.push(entry);
                return;
            }
            report.invalid_entries += 1;
            for failure in original {
                report.record_failure(failure);
            }
        }
    }
}

/// Run the strict RFC 8805 field rules over one CSV record.
///
/// `Ok(ValidEntry)` when every validated field passes; `Err(failures)` with
/// the per-field failures otherwise. Nothing is recorded here — the caller
/// decides whether the failures are final or feed a recovery attempt.
fn check_strict(line: usize, fields: &[String]) -> Result<ValidEntry, Vec<FieldFailure>> {
    let field = |i: usize| fields.get(i).map(String::as_str).unwrap_or("");
    let mut failures = Vec::new();

    // Field 0: ip_prefix — REQUIRED. A `/` means CIDR (parse as a network),
    // otherwise a bare address (parse as a host address), per RFC 8805 §2.1.1.1.
    let prefix = field(0);
    let prefix_net = parse_prefix(prefix);
    if prefix_net.is_none() {
        failures.push(FieldFailure {
            line,
            field: "ip_prefix",
            value: sample(prefix),
        });
    }

    // Field 1: alpha2code — optional, but if present must be two ASCII letters.
    let alpha2 = field(1);
    if !alpha2.is_empty() && !is_valid_alpha2(alpha2) {
        failures.push(FieldFailure {
            line,
            field: "alpha2code",
            value: sample(alpha2),
        });
    }

    // Field 2: region — optional, but if present must look like ISO 3166-2.
    let region = field(2);
    if !region.is_empty() && !is_valid_region(region) {
        failures.push(FieldFailure {
            line,
            field: "region",
            value: sample(region),
        });
    }

    if !failures.is_empty() {
        return Err(failures);
    }
    Ok(ValidEntry {
        line,
        // No failures implies the prefix parsed, so the expect is an
        // invariant, not a runtime check.
        prefix: prefix_net.expect("validated prefix parses"),
        alpha2code: alpha2.to_string(),
        region: region.to_string(),
        city: field(3).to_string(),
        postal_code: field(4).to_string(),
        repaired: false,
    })
}

/// Attempt the known recoverable repairs on a line that failed strict
/// validation.
///
/// Repairs are applied in order — whole-line dequote first (a parse-level
/// repair that can expose the fields the field-level repairs need), then the
/// region repairs — and compose: a dequoted line may also get its region
/// fixed. Returns the repaired fields and the repairs applied, or `None` if
/// no rule fired. The caller re-validates; a repair is honoured only when
/// the repaired line passes the strict rules, so a speculative repair can
/// never smuggle a bad line in.
fn recover_fields(
    line: usize,
    content: &str,
    fields: &[String],
) -> Option<(Vec<String>, Vec<LineRecovery>)> {
    let mut fields = fields.to_vec();
    let mut repairs: Vec<LineRecovery> = Vec::new();

    // 1. Whole-line dequote: a spreadsheet export may wrap the entire row
    //    in quotes, which CSV parses as one field holding the whole line.
    //    The first pass already unescaped that field's `""` into literal
    //    quotes, so `fields[0]` is the original row string — re-parsing it
    //    recovers the individual fields with their quoting intact.
    if fields.len() == 1
        && content.starts_with('"')
        && content.ends_with('"')
        && content.len() >= 2
        && let Some(dequoted) = parse_csv_line(&fields[0])
    {
        repairs.push(LineRecovery {
            line,
            kind: RecoveryKind::LineDequoted,
            from: sample(content),
            to: sample(&fields[0]),
        });
        fields = dequoted;
    }

    // 2. Region repairs, on whatever fields the line now has.
    let alpha2 = fields.get(1).map(String::as_str).unwrap_or("");
    let region = fields.get(2).map(String::as_str).unwrap_or("");
    if let Some((fixed, kind)) = repair_region(alpha2, region) {
        repairs.push(LineRecovery {
            line,
            kind,
            from: sample(region),
            to: sample(&fixed),
        });
        // A fired region repair implies `region` was non-empty, which
        // implies field 2 exists.
        fields[2] = fixed;
    }

    if repairs.is_empty() {
        None
    } else {
        Some((fields, repairs))
    }
}

/// Try to repair a malformed region against the line's country code.
///
/// Rules (each producing a distinct [`RecoveryKind`]):
/// - `_` used for `-`: `US_CA` → `US-CA` (all underscores replaced).
/// - Bare two-letter subdivision with a present, valid country: `CA` under
///   `US` → `US-CA`. The manufactured country segment is folded to the
///   canonical uppercase the store applies to `alpha2code`; the subdivision
///   stays as written.
/// - Region equal to the country — directly (`US` under `US`) or after the
///   underscore normalisation (`US_US` under `US`) — is dropped (empty)
///   rather than fabricating the nonexistent `US-US` subdivision.
///
/// Returns `None` when the region is empty or already valid, or when no
/// rule applies.
fn repair_region(alpha2: &str, region: &str) -> Option<(String, RecoveryKind)> {
    if region.is_empty() || is_valid_region(region) {
        return None;
    }
    let has_alpha2 = is_valid_alpha2(alpha2);

    // `_` used for `-`: normalise the separator, then re-check.
    if region.contains('_') {
        let fixed = region.replace('_', "-");
        if is_valid_region(&fixed) {
            // The normalised value must not be the forbidden `<CC>-<CC>`.
            if has_alpha2 && is_country_duplicate(&fixed, alpha2) {
                return Some((String::new(), RecoveryKind::RegionDroppedAsCountryDuplicate));
            }
            return Some((fixed, RecoveryKind::RegionUnderscoreSeparator));
        }
    }

    // Bare two-letter subdivision with a present, valid country: prefix it.
    if is_valid_alpha2(region) && has_alpha2 {
        if region.eq_ignore_ascii_case(alpha2) {
            return Some((String::new(), RecoveryKind::RegionDroppedAsCountryDuplicate));
        }
        return Some((
            format!("{}-{region}", alpha2.to_ascii_uppercase()),
            RecoveryKind::RegionCountryPrefixed,
        ));
    }

    None
}

/// Whether `region`'s subdivision segment repeats the country code — the
/// nonexistent `<CC>-<CC>` shape — compared case-insensitively.
fn is_country_duplicate(region: &str, alpha2: &str) -> bool {
    region
        .split_once('-')
        .is_some_and(|(_cc, sub)| sub.eq_ignore_ascii_case(alpha2))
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

/// Parse a single CSV line into its fields (RFC 4180 quoting), with every
/// field's leading and trailing Unicode whitespace removed.
///
/// The trim belongs here rather than at each field's own validation site so the
/// value a rule is checked against is the value that gets stored. Without it,
/// `US-CA ` passes the region rule (its pre-dash segment is still a clean
/// `US`) yet lands in the database as a value distinct from `US-CA`, and a
/// leading space turns an otherwise valid `US-CA` into a three-byte prefix
/// that fails. Trimming at the field boundary removes both failure modes at
/// once.
///
/// It also makes a whitespace-only optional field read as absent, which is
/// what a publisher who types a space instead of leaving the field blank
/// means — rather than rejecting the whole line over it.
///
/// "Whitespace" is Unicode `str::trim`, not ASCII-only: this is the
/// `StringRecord` path, where a non-breaking space or an ideographic space is
/// whitespace too. csv's narrower ASCII-only `ByteRecord::trim` would be the
/// inconsistent alternative here.
///
/// `None` if the line cannot be parsed as CSV (e.g. an unbalanced quote).
fn parse_csv_line(line: &str) -> Option<Vec<String>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        // `Fields` rather than `All`: this reader never reads headers, so
        // naming the field-only variant states the intent instead of leaning
        // on the two being equivalent here.
        .trim(csv::Trim::Fields)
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
    fn padded_fields_are_trimmed_before_validation() {
        // GIVEN a line padded with spaces around every field
        let report = validate(" 192.0.2.1 , US , US-CA , Somewhere , 12345 \n");
        // THEN the line is valid and every stored field is the trimmed value:
        // the rule and the persisted value see the same bytes
        assert_eq!(report.valid_entries, 1);
        assert!(report.failures.is_empty());
        let e = &report.entries[0];
        assert_eq!(e.alpha2code, "US");
        assert_eq!(e.region, "US-CA");
        assert_eq!(e.city, "Somewhere");
        assert_eq!(e.postal_code, "12345");
    }

    #[test]
    fn padded_region_neither_fails_nor_splits_the_value() {
        // GIVEN the two shapes that used to be broken: a trailing space that
        // validated but stored dirty, and a leading space that failed outright
        let trailing = validate("192.0.2.1,US,US-CA ,,\n");
        let leading = validate("192.0.2.1,US, US-CA,,\n");
        // THEN both are valid and both store the identical clean value, so a
        // publisher's padding can no longer make one province look like two
        assert_eq!(trailing.valid_entries, 1);
        assert_eq!(leading.valid_entries, 1);
        assert_eq!(trailing.entries[0].region, "US-CA");
        assert_eq!(leading.entries[0].region, "US-CA");
    }

    #[test]
    fn whitespace_only_optional_field_reads_as_absent() {
        // GIVEN each validated optional field holding a space rather than
        // being left blank
        let region = validate("192.0.2.1,US, ,,\n");
        let alpha2 = validate("192.0.2.1, ,,,\n");
        // THEN both lines are valid with that field simply absent, rather
        // than the whole line being rejected over a typographical space
        assert_eq!(region.valid_entries, 1);
        assert!(region.failures.is_empty());
        assert_eq!(region.entries[0].region, "");
        // AND the same holds for the other validated field, so the two
        // optional fields cannot diverge
        assert_eq!(alpha2.valid_entries, 1);
        assert!(alpha2.failures.is_empty());
        assert_eq!(alpha2.entries[0].alpha2code, "");
    }

    #[test]
    fn unicode_whitespace_is_whitespace() {
        // GIVEN a region padded with non-breaking spaces (U+00A0), which an
        // ASCII-only byte trim would leave alone
        let report = validate("192.0.2.1,US,\u{a0}US-CA\u{a0},,\n");
        // THEN it trims like any other space: this is the Unicode
        // `StringRecord` path, and the padded value is the clean one
        assert_eq!(report.valid_entries, 1);
        assert!(report.failures.is_empty());
        assert_eq!(report.entries[0].region, "US-CA");
    }

    #[test]
    fn trimming_does_not_excuse_a_malformed_region() {
        // GIVEN regions whose interior is wrong, which edge-trimming cannot
        // rescue
        let space_for_dash = validate("192.0.2.1,US,US CA,,\n");
        let padded_three_letter = validate("192.0.2.1,US, USA-CA ,,\n");
        // THEN both are still rejected — the trim normalises the edges, it
        // does not turn a bad code into a good one
        assert_eq!(space_for_dash.invalid_entries, 1);
        assert_eq!(space_for_dash.failures[0].field, "region");
        assert_eq!(padded_three_letter.invalid_entries, 1);
        assert_eq!(padded_three_letter.failures[0].field, "region");
    }

    // --- recoverable errors -------------------------------------------------

    #[test]
    fn region_underscore_is_recovered_to_dash() {
        // GIVEN a line whose region uses `_` instead of `-`
        let report = validate("192.0.2.1,US,US_CA,,\n");
        // THEN the line is accepted as a recovered entry with the repaired
        // region, and nothing is recorded as a failure
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.invalid_entries, 0);
        assert!(report.failures.is_empty());
        assert!(report.entries[0].repaired);
        assert_eq!(report.entries[0].region, "US-CA");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionUnderscoreSeparator
        );
        assert_eq!(report.recoveries[0].from, "US_CA");
        assert_eq!(report.recoveries[0].to, "US-CA");
    }

    #[test]
    fn bare_region_is_prefixed_with_the_line_country() {
        // GIVEN a two-letter region with no country prefix but a present
        // country
        let report = validate("192.0.2.1,US,CA,,\n");
        // THEN it is recovered as US-CA
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert!(report.entries[0].repaired);
        assert_eq!(report.entries[0].region, "US-CA");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionCountryPrefixed
        );
    }

    #[test]
    fn bare_region_without_country_is_not_recoverable() {
        // GIVEN a two-letter region but no country to prefix it with
        let report = validate("192.0.2.1,,CA,,\n");
        // THEN the line stays invalid with the original region failure
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.recovered_entries, 0);
        assert_eq!(report.failures[0].field, "region");
        assert!(report.recoveries.is_empty());
    }

    #[test]
    fn region_equal_to_country_is_dropped_not_fabricated() {
        // GIVEN a region that just repeats the country code
        let report = validate("192.0.2.1,US,US,,\n");
        // THEN the region is dropped (empty) rather than stored as the
        // nonexistent "US-US"
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionDroppedAsCountryDuplicate
        );
    }

    #[test]
    fn underscore_region_that_becomes_country_duplicate_is_dropped() {
        // GIVEN a `_`-separated region whose subdivision repeats the country
        let report = validate("192.0.2.1,US,US_US,,\n");
        // THEN the underscore normalisation must not fabricate "US-US" — the
        // duplicate check catches it and the region is dropped
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionDroppedAsCountryDuplicate
        );
    }

    #[test]
    fn prefixed_region_folds_the_country_segment_to_uppercase() {
        // GIVEN a lowercase country and a bare lowercase subdivision
        let report = validate("192.0.2.1,us,ca,,\n");
        // THEN the manufactured country segment is folded to the canonical
        // uppercase the store applies to alpha2code, while the subdivision
        // stays as written
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "US-ca");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionCountryPrefixed
        );
    }

    #[test]
    fn whole_line_quoted_is_dequoted_and_recovered() {
        // GIVEN a spreadsheet export that wrapped the entire row in quotes
        let report = validate("\"192.0.2.1,US,US-CA,Somewhere,12345\"\n");
        // THEN the line dequotes into its five fields and is recovered
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        let e = &report.entries[0];
        assert!(e.repaired);
        assert_eq!(e.prefix, "192.0.2.1/32".parse::<IpNet>().unwrap());
        assert_eq!(e.alpha2code, "US");
        assert_eq!(e.city, "Somewhere");
        assert_eq!(e.postal_code, "12345");
        assert_eq!(report.recoveries[0].kind, RecoveryKind::LineDequoted);
    }

    #[test]
    fn dequoted_line_keeps_inner_escaped_quotes() {
        // GIVEN a whole-line-quoted row whose city carries an escaped quote
        let report = validate("\"192.0.2.1,US,,abc\"\"def,12345\"\n");
        // THEN the second CSV pass unescapes `""` into a literal quote
        // (stripping the outer quotes from the raw line, not from the
        // already-unescaped field value, is what keeps this correct)
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].city, "abc\"def");
    }

    #[test]
    fn dequote_and_region_repair_compose() {
        // GIVEN a whole-line-quoted row whose region also uses `_`
        let report = validate("\"192.0.2.1,US,US_CA,Somewhere,\"\n");
        // THEN both repairs apply and the line is recovered once
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "US-CA");
        assert_eq!(report.recoveries.len(), 2);
        assert_eq!(report.recoveries[0].kind, RecoveryKind::LineDequoted);
        assert_eq!(
            report.recoveries[1].kind,
            RecoveryKind::RegionUnderscoreSeparator
        );
    }

    #[test]
    fn dequote_that_does_not_fix_the_line_is_not_reported_as_recovered() {
        // GIVEN a whole-line-quoted row whose prefix is still garbage inside
        let report = validate("\"not-an-ip,US,,,\"");
        // THEN the line is dropped with the original ip_prefix failure and
        // no recovery is recorded
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.recovered_entries, 0);
        assert!(report.recoveries.is_empty());
        assert_eq!(report.failures[0].field, "ip_prefix");
    }

    #[test]
    fn unrecoverable_line_with_repairable_region_keeps_original_failures() {
        // GIVEN a line with a bad prefix AND a repairable region
        let report = validate("bogus,US,US_CA,,\n");
        // THEN the line is dropped and the original failures are recorded —
        // the region repair is not reported for a dropped line
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.recovered_entries, 0);
        assert!(report.recoveries.is_empty());
        assert_eq!(report.failures.len(), 2);
        assert_eq!(report.failures[0].field, "ip_prefix");
        assert_eq!(report.failures[1].field, "region");
    }

    #[test]
    fn recovered_only_feed_is_still_a_geofeed() {
        // GIVEN a feed whose only entry needs repair
        let report = validate("192.0.2.1,US,US_CA,,\n");
        // THEN the file is still a geofeed
        assert!(report.is_geofeed());
    }

    #[test]
    fn mixed_strict_and_recovered_lines_are_counted_apart() {
        // GIVEN one strict-valid line and one recovered line
        let report = validate("192.0.2.1,US,US-CA,,\n192.0.2.2,US,US_CA,,\n");
        // THEN valid counts both, recovered counts only the repaired one
        assert_eq!(report.valid_entries, 2);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.invalid_entries, 0);
        assert!(!report.entries[0].repaired);
        assert!(report.entries[1].repaired);
    }

    #[test]
    fn recovery_list_is_capped_and_flagged() {
        // GIVEN more recovered lines than MAX_TRACKED_RECOVERIES
        let many = "192.0.2.1,US,US_CA,,\n".repeat(MAX_TRACKED_RECOVERIES + 5);
        let report = validate(&many);
        // THEN retained recoveries stop at the cap and truncation is flagged
        assert_eq!(report.recoveries.len(), MAX_TRACKED_RECOVERIES);
        assert!(report.recoveries_truncated);
        // AND every line was still counted recovered
        assert_eq!(report.recovered_entries, MAX_TRACKED_RECOVERIES + 5);
    }

    #[test]
    fn quoted_field_edge_whitespace_is_trimmed_too() {
        // GIVEN a quoted city padded with spaces. The trim runs after
        // unquoting, so quoting deliberately cannot shield edge whitespace.
        let report = validate("192.0.2.1,US,,\"  Somewhere  \",\n");
        // THEN the stored city is clean, while the interior space is kept
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].city, "Somewhere");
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

    #[test]
    fn extracts_the_rfc9632_signature_block() {
        // GIVEN a feed whose trailing comments carry a well-formed signature
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.0 - 192.0.2.255\n\
             # MIIGlwYJKoZIhvcNAQcC\n\
             # aGVsbG8=\n\
             # End Signature: 192.0.2.0 - 192.0.2.255\n",
        );
        // THEN the entry is still valid and the signature is captured verbatim
        assert_eq!(report.valid_entries, 1);
        let sig = report.signature.expect("signature present");
        assert_eq!(sig.start, "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(sig.end, "192.0.2.255".parse::<IpAddr>().unwrap());
        assert_eq!(sig.base64, "MIIGlwYJKoZIhvcNAQcCaGVsbG8=");
        assert_eq!(sig.start_line, 2);
        assert_eq!(sig.end_line, 5);
    }

    #[test]
    fn signature_block_does_not_affect_entry_counts() {
        // GIVEN two entries followed by a signature block
        let report = validate(
            "192.0.2.0/24,US,,,\n2001:db8::/32,DE,,,\n\
             # RPKI Signature: 192.0.2.0 - 192.0.2.255\n\
             # QUJD\n\
             # End Signature: 192.0.2.0 - 192.0.2.255\n",
        );
        // THEN both entries are valid and the signature lines are not counted
        assert_eq!(report.valid_entries, 2);
        assert_eq!(report.invalid_entries, 0);
        assert!(report.signature.is_some());
    }

    #[test]
    fn no_signature_when_there_are_no_markers() {
        // GIVEN a feed with ordinary comments but no signature markers
        let report = validate("# just a comment\n192.0.2.0/24,US,,,\n# another\n");
        // THEN there is no signature
        assert!(report.signature.is_none());
    }

    #[test]
    fn no_signature_when_block_is_unclosed() {
        // GIVEN an opening marker with base64 but no End marker
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.0 - 192.0.2.255\n\
             # QUJD\n",
        );
        // THEN the unclosed block is dropped
        assert!(report.signature.is_none());
    }

    #[test]
    fn no_signature_when_blob_is_empty() {
        // GIVEN markers with no base64 between them
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.0 - 192.0.2.255\n\
             # End Signature: 192.0.2.0 - 192.0.2.255\n",
        );
        // THEN an empty blob is treated as absent
        assert!(report.signature.is_none());
    }

    #[test]
    fn no_signature_when_range_is_cross_family() {
        // GIVEN a signature whose declared range mixes address families
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.0 - 2001:db8::1\n\
             # QUJD\n\
             # End Signature: 192.0.2.0 - 2001:db8::1\n",
        );
        // THEN the malformed range yields no signature
        assert!(report.signature.is_none());
    }

    #[test]
    fn no_signature_when_range_is_inverted() {
        // GIVEN a signature whose end precedes its start
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.200 - 192.0.2.10\n\
             # QUJD\n\
             # End Signature: 192.0.2.200 - 192.0.2.10\n",
        );
        // THEN the inverted range yields no signature
        assert!(report.signature.is_none());
    }

    #[test]
    fn second_opening_marker_poisons_the_block() {
        // GIVEN two opening markers before any close
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.0 - 192.0.2.255\n\
             # QUJD\n\
             # RPKI Signature: 198.51.100.0 - 198.51.100.255\n\
             # End Signature: 198.51.100.0 - 198.51.100.255\n",
        );
        // THEN the second opening poisons the block
        assert!(report.signature.is_none());
    }

    #[test]
    fn signature_with_ipv6_range_is_captured() {
        // GIVEN a well-formed v6 signature range
        let report = validate(
            "2001:db8::/32,DE,,,\n\
             # RPKI Signature: 2001:db8:: - 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\n\
             # QUJD\n\
             # End Signature: 2001:db8:: - 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\n",
        );
        // THEN the v6 range is captured
        let sig = report.signature.expect("v6 signature present");
        assert_eq!(sig.start, "2001:db8::".parse::<IpAddr>().unwrap());
        assert_eq!(
            sig.end,
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
                .parse::<IpAddr>()
                .unwrap()
        );
    }

    #[test]
    fn no_signature_when_open_range_is_unparseable() {
        // GIVEN an opening marker whose range is not two addresses
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: hello\n\
             # QUJD\n\
             # End Signature: 192.0.2.0 - 192.0.2.255\n",
        );
        // THEN the unparseable range poisons the block
        assert!(report.signature.is_none());
    }

    #[test]
    fn stray_close_marker_without_open_is_ignored() {
        // GIVEN a close marker with no preceding open marker
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # End Signature: 192.0.2.0 - 192.0.2.255\n",
        );
        // THEN it is just a comment — no signature
        assert!(report.signature.is_none());
        assert_eq!(report.valid_entries, 1);
    }

    #[test]
    fn two_complete_blocks_poison_the_second() {
        // GIVEN two fully-formed signature blocks
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.0 - 192.0.2.255\n\
             # QUJD\n\
             # End Signature: 192.0.2.0 - 192.0.2.255\n\
             # RPKI Signature: 198.51.100.0 - 198.51.100.255\n\
             # QUJD\n\
             # End Signature: 198.51.100.0 - 198.51.100.255\n",
        );
        // THEN the second opening poisons the whole thing (one signature max)
        assert!(report.signature.is_none());
    }

    #[test]
    fn non_base64_comment_inside_block_is_captured_verbatim() {
        // GIVEN a stray non-Base64 comment line inside the block
        let report = validate(
            "192.0.2.0/24,US,,,\n\
             # RPKI Signature: 192.0.2.0 - 192.0.2.255\n\
             # QUJD\n\
             # Generated by foobar\n\
             # End Signature: 192.0.2.0 - 192.0.2.255\n",
        );
        // THEN the blob is the raw concatenated comment text, NOT validated as
        // Base64 (documents the `RpkiSignature::base64` contract)
        let sig = report.signature.expect("signature present");
        assert_eq!(sig.base64, "QUJDGenerated by foobar");
    }

    #[test]
    fn parse_sig_range_splits_on_first_hyphen() {
        // GIVEN a `<start> - <end>` remainder
        let (s, e) = parse_sig_range(" 192.0.2.0 - 192.0.2.255").expect("parses");
        // THEN both ends parse (IPv6 has no hyphen, so the first `-` is the sep)
        assert_eq!(s, "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(e, "192.0.2.255".parse::<IpAddr>().unwrap());
        // AND a missing separator or unparseable address yields None
        assert!(parse_sig_range("hello").is_none());
        assert!(parse_sig_range("").is_none());
    }

    #[test]
    fn same_family_ordered_rejects_mixed_and_inverted() {
        // GIVEN v4 and v6 addresses
        let v4a: IpAddr = "192.0.2.0".parse().unwrap();
        let v4b: IpAddr = "192.0.2.255".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        // THEN only same-family, ordered pairs pass
        assert!(same_family_ordered(v4a, v4b));
        assert!(!same_family_ordered(v4b, v4a));
        assert!(!same_family_ordered(v4a, v6));
    }
}
