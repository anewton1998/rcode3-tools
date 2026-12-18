//! RFC 8805 geofeed validation.
//!
//! Validates the **bytes** of a downloaded feed and reports, per line, which
//! fields failed so the caller can log the offending field name and value.
//! Validation is deliberately lenient; the rule list lives at the field checks
//! in `check_strict`, and the repair policy and design rationale live in
//! `crates/task-bin/src/README.md#geofeed`.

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

/// Cap on the number of CIDR blocks one `start - end` range repair may
/// produce. The worst case is 62 for IPv4 and 254 for IPv6; a range
/// decomposing past this cap is treated as adversarial and refused, so
/// one line can never explode into hundreds of stored rows.
const MAX_CIDRS_PER_RANGE: usize = 32;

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
    /// The region used whitespace where `-` belongs (`US CA` → `US-CA`).
    RegionWhitespaceSeparator,
    /// The region was a bare two-letter subdivision code; it was prefixed
    /// with the line's own country code (`CA` under `US` → `US-CA`).
    RegionCountryPrefixed,
    /// The region equalled the line's country code (`US` under `US`); it was
    /// dropped rather than fabricating the nonexistent `US-US` subdivision.
    RegionDroppedAsCountryDuplicate,
    /// The region was unfixable but the line's country code is valid; it was
    /// replaced with `<CC>-ZZ` — the country with an unknown subdivision.
    RegionUnknownSubdivision,
    /// The prefix was written as an address range (`10.0.0.0 - 10.0.0.255`)
    /// rather than CIDR; it was decomposed into CIDR blocks, the first of
    /// which this line carries and the rest of which become synthetic
    /// sibling entries (see `ValidEntry::extra_prefixes`).
    IpRangeToCidr,
}

impl std::fmt::Display for RecoveryKind {
    /// Stable snake_case name for logs and counters.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::LineDequoted => "line_dequoted",
            Self::RegionUnderscoreSeparator => "region_underscore_separator",
            Self::RegionWhitespaceSeparator => "region_whitespace_separator",
            Self::RegionCountryPrefixed => "region_country_prefixed",
            Self::RegionDroppedAsCountryDuplicate => "region_dropped_as_country_duplicate",
            Self::RegionUnknownSubdivision => "region_unknown_subdivision",
            Self::IpRangeToCidr => "ip_range_to_cidr",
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
    /// Extra CIDR blocks produced by a range repair (a `start - end`
    /// prefix that decomposed into more than one CIDR). Empty unless the
    /// prefix repair fired; the caller persists each as an additional
    /// entry sharing this line's fields and line number.
    pub extra_prefixes: Vec<IpNet>,
}

/// The RFC 9632 §5 RPKI authenticator extracted from a geofeed's trailing
/// comment block, bracketed by `# RPKI Signature: <start> - <end>` and
/// `# End Signature: <start> - <end>`.
///
/// Captured only when well-formed (see `README.md#geofeed`). The closing
/// marker's range is not cross-checked against the opening range
/// (extraction-only scope).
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

/// Accumulates the RFC 9632 RPKI signature block across comment lines:
/// opened by a `# RPKI Signature:` marker, accumulating the following
/// `#`-comment lines as Base64, closed by a `# End Signature:` marker.
/// Captured only when well-formed — see `README.md#geofeed`.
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
/// Strict first; on failure one repair pass tries the known recoverable
/// errors (see [`recover_fields`]). A line that cannot be fully repaired is
/// recorded with its **original** failures.
fn validate_entry(line: usize, content: &str, fields: &[String], report: &mut GeofeedReport) {
    match check_strict(line, fields) {
        Ok(entry) => {
            report.valid_entries += 1;
            report.entries.push(entry);
        }
        Err(original) => {
            if let Some(repair) = recover_fields(line, content, fields)
                && let Ok(mut entry) = check_strict(line, &repair.fields)
            {
                entry.repaired = true;
                entry.extra_prefixes = repair.extra_prefixes;
                report.valid_entries += 1;
                report.recovered_entries += 1;
                for recovery in repair.repairs {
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
        extra_prefixes: Vec::new(),
    })
}

/// The outcome of a successful repair pass over a line: the repaired
/// fields, the repairs applied, and any extra CIDR blocks the prefix
/// range repair produced (empty unless a `start - end` prefix decomposed
/// into more than one block).
struct Repair {
    fields: Vec<String>,
    repairs: Vec<LineRecovery>,
    extra_prefixes: Vec<IpNet>,
}

/// Attempt the known recoverable repairs on a line that failed strict
/// validation.
///
/// Repairs are applied in order (whole-line dequote first, then the region
/// repairs) and compose. Returns the repaired fields and the repairs
/// applied, or `None` if no rule fired. The caller re-validates, so a
/// speculative repair can never smuggle a bad line in.
fn recover_fields(line: usize, content: &str, fields: &[String]) -> Option<Repair> {
    let mut fields = fields.to_vec();
    let mut repairs: Vec<LineRecovery> = Vec::new();
    let mut extra_prefixes: Vec<IpNet> = Vec::new();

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

    // 2. Prefix range: a `start - end` field becomes CIDR blocks. The
    //    line's own entry takes the first block; the rest ride along as
    //    extras for the caller to persist as additional entries.
    let prefix = fields.first().map(String::as_str).unwrap_or("");
    if !prefix.is_empty()
        && parse_prefix(prefix).is_none()
        && let Some(cidrs) = repair_prefix(prefix)
    {
        let joined = cidrs
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        repairs.push(LineRecovery {
            line,
            kind: RecoveryKind::IpRangeToCidr,
            from: sample(prefix),
            to: sample(&joined),
        });
        fields[0] = cidrs[0].to_string();
        extra_prefixes = cidrs[1..].to_vec();
    }

    // 3. Region repairs, on whatever fields the line now has.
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
        Some(Repair {
            fields,
            repairs,
            extra_prefixes,
        })
    }
}

/// Try to repair a malformed region against the line's country code.
///
/// Rules (each producing a distinct [`RecoveryKind`]): `_` used for `-`
/// (`US_CA` → `US-CA`); whitespace used for `-` (`US CA` → `US-CA`) —
/// both via [`separators_to_dash`]; a bare two-letter subdivision with a
/// present, valid country is prefixed with it — the manufactured country
/// segment is folded to canonical uppercase, the subdivision stays as
/// written; a region equal to the country (directly or after separator
/// normalisation) is dropped rather than fabricating the nonexistent
/// `US-US` subdivision. As a last resort, an unfixable region with a
/// present, valid country becomes `<CC>-ZZ` — the country with an unknown
/// subdivision — so the line's country information survives instead of
/// the line being dropped.
///
/// Returns `None` when the region is empty or already valid, or when no
/// rule applies (which requires the country to be absent or invalid).
fn repair_region(alpha2: &str, region: &str) -> Option<(String, RecoveryKind)> {
    if region.is_empty() || is_valid_region(region) {
        return None;
    }
    let has_alpha2 = is_valid_alpha2(alpha2);

    // A mistyped separator (`_` or whitespace): normalise the runs to a
    // single `-`, then re-check. Underscore wins the classification when
    // both appear.
    if region.contains('_') || region.chars().any(char::is_whitespace) {
        let fixed = separators_to_dash(region);
        if is_valid_region(&fixed) {
            // The normalised value must not be the forbidden `<CC>-<CC>`.
            if has_alpha2 && is_country_duplicate(&fixed, alpha2) {
                return Some((String::new(), RecoveryKind::RegionDroppedAsCountryDuplicate));
            }
            let kind = if region.contains('_') {
                RecoveryKind::RegionUnderscoreSeparator
            } else {
                RecoveryKind::RegionWhitespaceSeparator
            };
            return Some((fixed, kind));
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

    // Last resort: the region is unfixable but the country is known — keep
    // the country and mark the subdivision unknown (`ZZ`).
    if has_alpha2 {
        return Some((
            format!("{}-ZZ", alpha2.to_ascii_uppercase()),
            RecoveryKind::RegionUnknownSubdivision,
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

/// Normalise separator characters: `_` and whitespace become `-`, any run
/// of separator characters (`_`, whitespace, `-`) collapses to a single
/// `-`, and edge separator runs are dropped — so a sloppy value never
/// lands as `US--CA` or `US-CA-`. The dash is deferred until a
/// non-separator arrives, which is what drops the trailing run. Shared by
/// the region separator repairs and the prefix range repair so the
/// normalisers cannot drift.
fn separators_to_dash(region: &str) -> String {
    let mut out = String::with_capacity(region.len());
    let mut pending = false;
    for c in region.chars() {
        if c == '_' || c.is_whitespace() || c == '-' {
            pending = true;
        } else {
            if pending && !out.is_empty() {
                out.push('-');
            }
            pending = false;
            out.push(c);
        }
    }
    out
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

/// Try to repair a malformed prefix field written as an address range —
/// `10.0.0.0 - 10.0.0.255` in any spacing variant (`10.0.0.0-10.0.0.255`,
/// space-separated, doubled separators) — into CIDR blocks.
///
/// The field is separator-normalised (see [`separators_to_dash`]) so every
/// spacing flavour collapses to `start-end`, then split on the single `-`
/// (safe: neither address family contains a hyphen). Both ends must parse
/// as same-family, ordered addresses, and the inclusive range must
/// decompose into at most [`MAX_CIDRS_PER_RANGE`] blocks.
///
/// Returns the blocks in ascending order, or `None` when the field is not
/// a repairable range.
fn repair_prefix(field: &str) -> Option<Vec<IpNet>> {
    let collapsed = separators_to_dash(field);
    let (a, b) = collapsed.split_once('-')?;
    let start = a.parse::<IpAddr>().ok()?;
    let end = b.parse::<IpAddr>().ok()?;
    if !same_family_ordered(start, end) {
        return None;
    }
    range_to_cidrs(start, end)
}

/// Decompose an inclusive address range into the minimal ascending set of
/// CIDR blocks that exactly covers it.
///
/// At each step the largest block starting at the current address is
/// emitted: its size is bounded by the address's own alignment (the
/// lowest set bit) and by the span remaining under `end`. `None` if the
/// decomposition exceeds [`MAX_CIDRS_PER_RANGE`].
fn range_to_cidrs(start: IpAddr, end: IpAddr) -> Option<Vec<IpNet>> {
    let bits: u32 = if start.is_ipv4() { 32 } else { 128 };
    let mut cur = to_u128(start);
    let end = to_u128(end);
    let mut cidrs = Vec::new();
    while cur <= end {
        // Largest block at `cur`: bounded by the address's own alignment
        // (its lowest set bit) and by the span remaining under `end`.
        let align = cur.trailing_zeros().min(bits);
        let span = match (end - cur).checked_add(1) {
            Some(count) => 127 - count.leading_zeros(),
            // The range covers the whole u128 space, so the span is 2^128.
            None => 128,
        };
        let host_bits = align.min(span).min(bits);
        let prefix = (bits - host_bits) as u8;
        let addr = match start {
            IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::from(cur as u32)),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::from(cur.to_be_bytes())),
        };
        // The alignment bound guarantees `addr` is the block's network
        // address, so the only failure mode is a bad prefix — impossible
        // here by construction.
        cidrs.push(IpNet::new(addr, prefix).expect("aligned address with in-range prefix"));
        if cidrs.len() > MAX_CIDRS_PER_RANGE {
            return None;
        }
        if host_bits >= 128 {
            break;
        }
        // A block ending exactly at the top of the address space overflows
        // the advance; that means the range is fully covered, so stop.
        match cur.checked_add(1u128 << host_bits) {
            Some(next) => cur = next,
            None => break,
        }
    }
    Some(cidrs)
}

/// Widen an address into the u128 space the range decomposition walks in.
fn to_u128(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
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
/// field's leading and trailing Unicode whitespace removed — the trim lives
/// here so the value a rule is checked against is the value that gets
/// stored (see `README.md#geofeed`).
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
        // GIVEN a valid prefix but a malformed region with no country to
        // fall back on (a present country would recover it as `<CC>-ZZ`)
        let report = validate("192.0.2.1,,NOTAREGION,,\n");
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
        // remainder into the last field rather than erroring) and no
        // country to fall back on
        let report = validate("192.0.2.1,,\"unterminated,,\n");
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
        // GIVEN a valid region and one whose prefix is not alpha2 (with no
        // country, so the `<CC>-ZZ` fallback cannot rescue it)
        let ok = validate("192.0.2.1,US,US-CA,,\n");
        let bad = validate("192.0.2.1,,USA-CA,,\n");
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
        // GIVEN regions whose interior is wrong, which edge-trimming
        // cannot rescue (and no country, so nothing repairs them)
        let bad_prefix_seg = validate("192.0.2.1,,USA-CA,,\n");
        let bad_prefix_ws = validate("192.0.2.1,,USA CA,,\n");
        // THEN both are still rejected — the trim normalises the edges, it
        // does not turn a bad code into a good one
        assert_eq!(bad_prefix_ws.invalid_entries, 1);
        assert_eq!(bad_prefix_ws.failures[0].field, "region");
        assert_eq!(bad_prefix_seg.invalid_entries, 1);
        assert_eq!(bad_prefix_seg.failures[0].field, "region");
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
    fn double_underscore_collapses_to_single_dash() {
        // GIVEN a `_`-separated region with a doubled separator
        let report = validate("192.0.2.1,US,US__CA,,\n");
        // THEN the separator run collapses to one `-` rather than storing
        // the ugly "US--CA"
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "US-CA");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionUnderscoreSeparator
        );
    }

    #[test]
    fn region_whitespace_is_recovered_to_dash() {
        // GIVEN a line whose region uses a space instead of `-`
        let report = validate("192.0.2.1,US,US CA,,\n");
        // THEN the line is accepted as a recovered entry with the repaired
        // region
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.invalid_entries, 0);
        assert!(report.entries[0].repaired);
        assert_eq!(report.entries[0].region, "US-CA");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionWhitespaceSeparator
        );
        assert_eq!(report.recoveries[0].from, "US CA");
        assert_eq!(report.recoveries[0].to, "US-CA");
    }

    #[test]
    fn whitespace_runs_collapse_to_single_dash() {
        // GIVEN regions with doubled whitespace and whitespace adjacent to
        // an existing hyphen
        let double_space = validate("192.0.2.1,US,US  CA,,\n");
        let space_hyphen = validate("192.0.2.1,US,US -CA,,\n");
        // THEN every separator run collapses to a single `-`
        assert_eq!(double_space.entries[0].region, "US-CA");
        assert_eq!(space_hyphen.entries[0].region, "US-CA");
        assert_eq!(
            double_space.recoveries[0].kind,
            RecoveryKind::RegionWhitespaceSeparator
        );
        assert_eq!(
            space_hyphen.recoveries[0].kind,
            RecoveryKind::RegionWhitespaceSeparator
        );
    }

    #[test]
    fn unicode_whitespace_region_is_recovered() {
        // GIVEN a region separated by a non-breaking space (U+00A0)
        let report = validate("192.0.2.1,US,US\u{a0}CA,,\n");
        // THEN it normalises like any other whitespace separator
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "US-CA");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionWhitespaceSeparator
        );
    }

    #[test]
    fn whitespace_region_that_becomes_country_duplicate_is_dropped() {
        // GIVEN a whitespace-separated region whose subdivision repeats
        // the country
        let report = validate("192.0.2.1,US,US US,,\n");
        // THEN the normalisation must not fabricate "US-US" — the region
        // is dropped
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionDroppedAsCountryDuplicate
        );
    }

    #[test]
    fn edge_separator_runs_are_trimmed_by_the_collapse() {
        // GIVEN regions with trailing and leading separator runs
        let trailing = validate("192.0.2.1,US,US_CA_,,\n");
        let leading = validate("192.0.2.1,US,_US-CA,,\n");
        // THEN the edge runs are dropped rather than stored as `US-CA-`
        // or `-US-CA`
        assert_eq!(trailing.entries[0].region, "US-CA");
        assert_eq!(leading.entries[0].region, "US-CA");
        assert_eq!(
            trailing.recoveries[0].kind,
            RecoveryKind::RegionUnderscoreSeparator
        );
        assert_eq!(
            leading.recoveries[0].kind,
            RecoveryKind::RegionUnderscoreSeparator
        );
    }

    #[test]
    fn mixed_separators_report_the_underscore_kind() {
        // GIVEN a region that mistypes the separator with both `_` and a
        // space
        let report = validate("192.0.2.1,US,US CA_XB,,\n");
        // THEN the value is clean and the underscore branch wins the
        // classification (pinned precedence)
        assert_eq!(report.entries[0].region, "US-CA-XB");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionUnderscoreSeparator
        );
    }

    #[test]
    fn separator_only_region_falls_back_to_unknown() {
        // GIVEN a region that is nothing but separators
        let report = validate("192.0.2.1,US,__,,\n");
        // THEN the collapse leaves nothing usable and the last-resort rule
        // replaces it with the unknown subdivision
        assert_eq!(report.entries[0].region, "US-ZZ");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionUnknownSubdivision
        );
    }

    #[test]
    fn bare_zz_region_is_country_prefixed_not_replaced() {
        // GIVEN a bare `ZZ` subdivision under a valid country
        let report = validate("192.0.2.1,US,ZZ,,\n");
        // THEN it takes the country-prefix repair — same final value,
        // different warning code
        assert_eq!(report.entries[0].region, "US-ZZ");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionCountryPrefixed
        );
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
    fn unfixable_region_with_country_becomes_unknown_subdivision() {
        // GIVEN a region no repair can fix but a valid country
        let report = validate("192.0.2.1,US,NOTAREGION,,\n");
        // THEN the line is recovered as the country with an unknown
        // subdivision instead of being dropped
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.invalid_entries, 0);
        assert!(report.entries[0].repaired);
        assert_eq!(report.entries[0].region, "US-ZZ");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionUnknownSubdivision
        );
        assert_eq!(report.recoveries[0].from, "NOTAREGION");
        assert_eq!(report.recoveries[0].to, "US-ZZ");
    }

    #[test]
    fn unknown_subdivision_folds_the_country_to_uppercase() {
        // GIVEN a lowercase country with an unfixable region
        let report = validate("192.0.2.1,us,NOTAREGION,,\n");
        // THEN the manufactured country segment is folded to canonical
        // uppercase
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].region, "US-ZZ");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionUnknownSubdivision
        );
    }

    #[test]
    fn separator_normalisation_that_stays_invalid_falls_back_to_unknown() {
        // GIVEN a `_`-separated region whose normalised form is still not a
        // valid region (three-letter prefix), but the country is valid
        let report = validate("192.0.2.1,US,XXX_YY,,\n");
        // THEN the underscore repair does not apply and the last-resort
        // rule replaces the region with US-ZZ
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "US-ZZ");
        assert_eq!(
            report.recoveries[0].kind,
            RecoveryKind::RegionUnknownSubdivision
        );
    }

    #[test]
    fn unfixable_region_without_country_stays_invalid() {
        // GIVEN an unfixable region with no country to build `<CC>-ZZ` from
        let report = validate("192.0.2.1,,NOTAREGION,,\n");
        // THEN the line is still dropped with the original region failure
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.recovered_entries, 0);
        assert_eq!(report.failures[0].field, "region");
        assert!(report.recoveries.is_empty());
    }

    #[test]
    fn dequote_and_unknown_subdivision_repair_compose() {
        // GIVEN a whole-line-quoted row whose region is unfixable but the
        // country is valid
        let report = validate("\"192.0.2.1,US,NOTAREGION,Somewhere,\"\n");
        // THEN both repairs apply and the line is recovered once
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].region, "US-ZZ");
        assert_eq!(report.recoveries.len(), 2);
        assert_eq!(report.recoveries[0].kind, RecoveryKind::LineDequoted);
        assert_eq!(
            report.recoveries[1].kind,
            RecoveryKind::RegionUnknownSubdivision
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

    // --- prefix range repair -------------------------------------------

    #[test]
    fn ip_range_is_repaired_to_cidr() {
        // GIVEN a prefix written as a space-hyphen-space range
        let report = validate("10.0.0.0 - 10.0.0.255,US,,,\n");
        // THEN the line is recovered as the single /24 it describes
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert!(report.entries[0].repaired);
        assert_eq!(report.entries[0].prefix, "10.0.0.0/24".parse().unwrap());
        assert!(report.entries[0].extra_prefixes.is_empty());
        assert_eq!(report.recoveries[0].kind, RecoveryKind::IpRangeToCidr);
        assert_eq!(report.recoveries[0].from, "10.0.0.0 - 10.0.0.255");
        assert_eq!(report.recoveries[0].to, "10.0.0.0/24");
    }

    #[test]
    fn ip_range_decomposes_into_multiple_cidrs() {
        // GIVEN a range that is not a single CIDR
        let report = validate("10.0.0.1 - 10.0.0.6,US,,,\n");
        // THEN the line takes the first block and the rest ride along as
        // extras
        assert_eq!(report.entries[0].prefix, "10.0.0.1/32".parse().unwrap());
        assert_eq!(
            report.entries[0].extra_prefixes,
            vec![
                "10.0.0.2/31".parse().unwrap(),
                "10.0.0.4/31".parse().unwrap(),
                "10.0.0.6/32".parse().unwrap(),
            ]
        );
        assert_eq!(report.recoveries[0].kind, RecoveryKind::IpRangeToCidr);
        assert_eq!(
            report.recoveries[0].to,
            "10.0.0.1/32 10.0.0.2/31 10.0.0.4/31 10.0.0.6/32"
        );
    }

    #[test]
    fn range_spacing_variants_all_repair() {
        // GIVEN the same range written with no space, wide space, space
        // only, and a doubled separator
        let no_space = validate("10.0.0.0-10.0.0.255,US,,,\n");
        let wide = validate("10.0.0.0   -   10.0.0.255,US,,,\n");
        let space_only = validate("10.0.0.0 10.0.0.255,US,,,\n");
        let double_dash = validate("10.0.0.0--10.0.0.255,US,,,\n");
        // THEN every variant recovers to the same /24
        for report in [no_space, wide, space_only, double_dash] {
            assert_eq!(report.valid_entries, 1);
            assert_eq!(report.entries[0].prefix, "10.0.0.0/24".parse().unwrap());
        }
    }

    #[test]
    fn ipv6_range_is_repaired() {
        // GIVEN a v6 range that is exactly a /32
        let report = validate("2001:db8:: - 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,US,,,\n");
        // THEN it decomposes to the single /32
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].prefix, "2001:db8::/32".parse().unwrap());
    }

    #[test]
    fn reversed_range_is_not_repairable() {
        // GIVEN a range whose end precedes its start
        let report = validate("10.0.0.255 - 10.0.0.0,US,,,\n");
        // THEN the line is dropped with the original prefix failure
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures[0].field, "ip_prefix");
    }

    #[test]
    fn cross_family_range_is_not_repairable() {
        // GIVEN a range that mixes address families
        let report = validate("10.0.0.0 - 2001:db8::1,US,,,\n");
        // THEN the line is dropped
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures[0].field, "ip_prefix");
    }

    #[test]
    fn half_range_is_not_repairable() {
        // GIVEN a field with only one side of the range
        let trailing = validate("10.0.0.0 -,US,,,\n");
        let leading = validate("- 10.0.0.0,US,,,\n");
        // THEN neither half passes
        assert_eq!(trailing.invalid_entries, 1);
        assert_eq!(leading.invalid_entries, 1);
    }

    #[test]
    fn three_endpoint_range_is_not_repairable() {
        // GIVEN a field with three endpoints
        let report = validate("10.0.0.0 - 10.0.0.1 - 10.0.0.2,US,,,\n");
        // THEN the extra endpoint makes the right side unparseable
        assert_eq!(report.invalid_entries, 1);
        assert_eq!(report.failures[0].field, "ip_prefix");
    }

    #[test]
    fn oversized_range_decomposition_is_refused() {
        // GIVEN a range that decomposes into more than the cap
        let report = validate("0.0.0.1 - 255.255.255.254,US,,,\n");
        // THEN the repair is refused and the line dropped
        assert_eq!(report.invalid_entries, 1);
        assert!(report.recoveries.is_empty());
    }

    #[test]
    fn dequote_range_and_region_repair_compose() {
        // GIVEN a whole-line-quoted row whose prefix is a two-block range
        // and whose region uses `_`
        let report = validate("\"10.0.0.1 - 10.0.0.2,US,US_CA,,\"\n");
        // THEN all three repairs apply and the line is recovered once
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.recovered_entries, 1);
        assert_eq!(report.entries[0].prefix, "10.0.0.1/32".parse().unwrap());
        assert_eq!(
            report.entries[0].extra_prefixes,
            vec!["10.0.0.2/32".parse().unwrap()]
        );
        assert_eq!(report.entries[0].region, "US-CA");
        assert_eq!(report.recoveries.len(), 3);
        assert_eq!(report.recoveries[0].kind, RecoveryKind::LineDequoted);
        assert_eq!(report.recoveries[1].kind, RecoveryKind::IpRangeToCidr);
        assert_eq!(
            report.recoveries[2].kind,
            RecoveryKind::RegionUnderscoreSeparator
        );
    }

    #[test]
    fn single_host_range_is_one_host_route() {
        // GIVEN a range whose two ends are the same address
        let report = validate("10.0.0.1 - 10.0.0.1,US,,,\n");
        // THEN it is a single /32 with no extras
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].prefix, "10.0.0.1/32".parse().unwrap());
        assert!(report.entries[0].extra_prefixes.is_empty());
    }

    #[test]
    fn full_v4_range_is_the_default_route() {
        // GIVEN the whole IPv4 space as a range
        let report = validate("0.0.0.0 - 255.255.255.255,US,,,\n");
        // THEN it is a single default route
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].prefix, "0.0.0.0/0".parse().unwrap());
        assert!(report.entries[0].extra_prefixes.is_empty());
    }

    #[test]
    fn full_v6_range_is_the_default_route() {
        // GIVEN the whole IPv6 space as a range
        let report = validate(":: - ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,US,,,\n");
        // THEN it is a single default route (the host_bits >= 128 break)
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].prefix, "::/0".parse().unwrap());
        assert!(report.entries[0].extra_prefixes.is_empty());
    }

    #[test]
    fn v6_range_to_top_of_space_does_not_overflow() {
        // GIVEN a v6 range whose final block ends exactly at the top of
        // the address space (the advance would overflow u128)
        let report = validate("8000:: - ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,US,,,\n");
        // THEN it decomposes to the single 8000::/1 block, not a bogus
        // wrapped ::/0 sibling
        assert_eq!(report.valid_entries, 1);
        assert_eq!(report.entries[0].prefix, "8000::/1".parse().unwrap());
        assert!(report.entries[0].extra_prefixes.is_empty());
    }

    #[test]
    fn exactly_cap_blocks_is_accepted() {
        // GIVEN a range that decomposes to exactly MAX_CIDRS_PER_RANGE
        // blocks
        let report = validate("0.0.0.1 - 255.255.255.255,US,,,\n");
        // THEN the cap allows it: 1 + 7 + 24 = 32 blocks
        assert_eq!(report.valid_entries, 1);
        assert_eq!(
            report.entries[0].extra_prefixes.len(),
            MAX_CIDRS_PER_RANGE - 1
        );
    }
}
