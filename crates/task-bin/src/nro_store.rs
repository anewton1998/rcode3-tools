//! Producer-side loader for the NRO delegation tables
//! (`nro_ip_networks` / `nro_asn_allocations`, see [`db::nro`]).
//!
//! The half of the old `nro-enqueue` pipeline that populates the reference
//! tables, split out so the **producer** binary (`nro-extended-stats`) owns
//! it: every snapshot is UPSERTed in the same run, whether or not a dequeue
//! worker is idle. `nro-enqueue` keeps only the queue.
//!
//! Design notes:
//! - **Latest-state UPSERT.** Rows key on `network` / `(registry,
//!   asn_start)`, so a load is idempotent and a failed run can be re-run
//!   against the same artifact. `snapshot_serial` records which snapshot last
//!   wrote each row.
//! - **Per-batch atomicity only.** Records are buffered and flushed every
//!   `batch_size` in one transaction — short transactions keep write locks
//!   off the gateway's readers — so a full feed is ~800 independent commits
//!   and a mid-load reader sees a mix of snapshot *N* and *N-1*. Each row is
//!   whole; there is no whole-load atomicity, and retiring is a separate step
//!   (below).
//! - **Nothing is silently dropped.** Unparseable lines are counted in
//!   [`StoreStats::unparsed`], and every write and rejection is also kept per
//!   RIR in [`StoreStats::by_registry`], so one registry's format break
//!   shows as its own count rather than diluting the global one.
//! - **No idle gate.** The reference tables are cheap latest-state data, not
//!   the rate-limited resource, so they always advance to the newest
//!   snapshot.
//! - **Staleness sweep, with guards.** The file is a *complete* snapshot, so
//!   rows this load did not touch have left the delegation set and [`sweep`]
//!   retires them — what stops a de-allocated network, or an ASN that moved
//!   between RIRs, lingering under its old holder. Being the only destructive
//!   step, it withholds on any doubt: no serial, a RIR missing from the feed,
//!   a serial older than what is stored, or a deletion over tolerance
//!   ([`MAX_STALE_DELETION_RATIO`], settable via the producer's
//!   `--max-stale-deletion-ratio`). The outcome is reported either way in
//!   [`StoreStats::sweep`].
//! - **A wrong sweep is survivable.** The tables are a pure projection of the
//!   feed, so an over-eager sweep is corrected by the next successful load —
//!   the net under residual cases the guards cannot see, such as a file
//!   truncated *after* its serial record.
//! - **One producer at a time.** The sweep takes a transaction-scoped
//!   advisory lock; the load as a whole assumes exclusive write access.

use std::collections::{HashMap, HashSet};
use std::io::BufRead;

use thiserror::Error;

use db::{
    Db, nro,
    results::{Registry, all_registries},
};

use crate::nro::{
    DelegationRecord, is_iana_line, is_serial_line, is_summary_line, parse_delegation_line,
};

/// Default share of a delegation table one [`sweep`] may delete before the
/// load is treated as suspect. A complete daily snapshot only drops rows
/// that genuinely left the delegation set — a few tenths of a percent a
/// day — so a larger share means a truncated or partial feed, and the sweep
/// stands down instead.
///
/// Only the default: `nro-extended-stats` exposes it as
/// `--max-stale-deletion-ratio` so a known bulk deallocation can load
/// without recompiling the tolerance.
pub const MAX_STALE_DELETION_RATIO: f64 = 0.05;

/// Counts produced by one [`store_stats`] pass over a stats stream.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StoreStats {
    /// IP network rows UPSERTed into `nro_ip_networks` (inserted or updated).
    pub networks_upserted: usize,
    /// ASN allocation rows UPSERTed into `nro_asn_allocations` (inserted or
    /// updated).
    pub asns_upserted: usize,
    /// NRO serial records skipped.
    pub skipped_serial: usize,
    /// Aggregate summary records skipped.
    pub skipped_summary: usize,
    /// IANA reserved records skipped.
    pub skipped_iana: usize,
    /// Lines that are neither skipped nor a parseable delegation record.
    pub unparsed: usize,
    /// What the post-load staleness sweep ([`sweep`]) decided to do.
    pub sweep: SweepOutcome,
    /// Per-RIR breakdown of what this pass wrote and rejected, so a registry
    /// that contributed nothing — or whose records stopped parsing — is
    /// visible without grepping the feed. A registry appears as soon as any
    /// line names it; the run-detail JSON renders all five, zero-filled.
    ///
    /// Row counts are rows **pushed**, not rows held: they can exceed the
    /// flat [`Self::networks_upserted`] / [`Self::asns_upserted`] when a
    /// batch carries duplicate conflict keys, which the DB collapses before
    /// the `UNNEST` — on `network` for networks, on `(registry, asn_start)`
    /// for ASNs. The network key is global, so a cross-registry collision
    /// (impossible in a well-formed feed) would also leave a registry's count
    /// claiming a row that now belongs to another RIR. The flat counters stay
    /// authoritative.
    pub by_registry: HashMap<Registry, RegistryStats>,
    /// Unparsed lines whose first field names no known RIR, kept apart from
    /// the per-registry split so "we could not attribute this" never hides
    /// inside a registry's numbers.
    pub unknown_unparsed: usize,
}

/// One RIR's share of a [`store_stats`] pass. Records and rows are counted
/// separately: a non-CIDR IPv4 record decomposes into several canonical
/// blocks, so one source record can push many network rows. See
/// [`StoreStats::by_registry`] for why pushed is not what the tables hold.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RegistryStats {
    /// Successfully parsed IP delegation records pushed for this registry.
    pub ip_records: usize,
    /// IPv4 network rows pushed (one per canonical block of a decomposed
    /// record).
    pub ipv4_rows: usize,
    /// IPv6 network rows pushed (always one per record).
    pub ipv6_rows: usize,
    /// ASN delegation records pushed for this registry.
    pub asn_records: usize,
    /// Lines whose first field names this registry but that failed to parse
    /// as a delegation record — the shape of a per-registry format break.
    pub unparsed: usize,
}

/// What the post-load staleness sweep ([`sweep`]) decided.
///
/// Modelled as an outcome rather than a bare count so a withheld sweep is as
/// visible in the run detail as a performed one: "deleted nothing" and
/// "refused to delete" must never look alike.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SweepOutcome {
    /// The pass never reached the sweep (it aborted earlier).
    #[default]
    NotRun,
    /// Rows absent from this snapshot were deleted.
    Executed {
        /// Rows removed from `nro_ip_networks`.
        networks: u64,
        /// Rows removed from `nro_asn_allocations`.
        asns: u64,
    },
    /// The sweep stood down; [`SkipReason`] says why.
    Skipped(SkipReason),
}

/// Why the staleness sweep withheld itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The feed carried no serial, so "written by this snapshot" is
    /// undefined — and sweeping on a `NULL` serial would match every
    /// serial-bearing row in the tables.
    NoSerial,
    /// This load did not cover all five RIRs, so the absent registries would
    /// have their rows deleted wholesale by a partial upstream merge.
    ///
    /// This is *registry* completeness, not per-table completeness: a feed
    /// that mentions every RIR but whose IPv4 lines all failed to parse for
    /// one of them passes this guard and would sweep that registry's network
    /// rows. The volume guard is the backstop there, since a whole registry's
    /// worth of networks is far more than a day of churn.
    IncompleteFeed,
    /// This snapshot is older than data already stored (a replayed or
    /// mis-pointed file), so sweeping would replace newer rows with older
    /// ones' absence.
    SerialBackwards,
    /// More than the configured tolerance (default
    /// [`MAX_STALE_DELETION_RATIO`]) of a table would have gone at once,
    /// which reads as a truncated feed rather than a day's churn.
    DeletionVolume,
}

impl SkipReason {
    /// A stable snake_case token for the `task_runs` detail JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoSerial => "no_serial",
            Self::IncompleteFeed => "incomplete_feed",
            Self::SerialBackwards => "serial_backwards",
            Self::DeletionVolume => "deletion_volume",
        }
    }
}

/// Errors that abort a [`store_stats`] pass.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The stats stream could not be read.
    #[error("read error: {0}")]
    Read(#[from] std::io::Error),
    /// A delegation-table transaction failed.
    #[error("database error: {0}")]
    Db(#[from] db::DbError),
}

/// What a single stream line contributes to the load.
///
/// Splitting the classification out keeps [`store_stats`] a thin accumulate-
/// and-flush loop and makes the line routing testable without a database.
#[derive(Debug, PartialEq, Eq)]
enum LineKind {
    /// Blank or whitespace-only: contributes nothing.
    Blank,
    /// The NRO serial record that opens the file.
    Serial,
    /// An NRO aggregate-summary record.
    Summary,
    /// An IANA reserved-resource record.
    Iana,
    /// A persistable delegation record.
    Record(DelegationRecord),
    /// Neither skipped nor parseable — a malformed line or a feed-format change.
    Unparsed,
}

/// Route one stream line to its [`LineKind`].
fn classify(line: &str) -> LineKind {
    if line.trim().is_empty() {
        return LineKind::Blank;
    }
    if is_serial_line(line) {
        return LineKind::Serial;
    }
    if is_summary_line(line) {
        return LineKind::Summary;
    }
    if is_iana_line(line) {
        return LineKind::Iana;
    }
    match parse_delegation_line(line) {
        Some(record) => LineKind::Record(record),
        None => LineKind::Unparsed,
    }
}

/// The RIR a stream line names in its first field, if any — used to attribute
/// *unparsed* lines to the registry they came from. A line whose first field
/// is not a known RIR handle names none, and the caller keeps it in the
/// unknown bucket.
fn registry_of(line: &str) -> Option<Registry> {
    line.split('|').next().and_then(|f| f.parse().ok())
}

/// Read `reader` line by line and UPSERT every delegation record into the NRO
/// delegation tables.
///
/// Skipped lines (serial / summary / IANA) are counted and ignored;
/// unparseable lines are counted as [`StoreStats::unparsed`]. The rest are
/// buffered and flushed every `batch_size` records (plus a final flush), each
/// flush one transaction writing both tables.
///
/// `snapshot_serial` is provenance on every row written — pass the NRO serial
/// from the file's opening record ([`crate::nro::serial_of`]). The staleness
/// sweep compares against it, so `None` means nothing is ever retired.
/// `max_stale_deletion_ratio` (expected `0.0..=1.0`) bounds what the sweep
/// may delete per pass; out of range, or `NaN`, it fails safe by refusing to
/// delete rather than by disabling itself.
///
/// # Errors
///
/// [`StoreError::Read`] when the stream cannot be read, [`StoreError::Db`]
/// when a batch transaction or the sweep fails.
pub async fn store_stats<R: BufRead>(
    db: &Db,
    reader: R,
    snapshot_serial: Option<&str>,
    batch_size: usize,
    max_stale_deletion_ratio: f64,
) -> Result<StoreStats, StoreError> {
    // Guard against a zero batch size (the CLI already rejects it, but this
    // function is public): a zero would flush one record at a time.
    let batch_size = batch_size.max(1);
    let mut stats = StoreStats::default();

    // Owned buffers for the current batch, cleared together at each flush.
    let mut ip_rows: Vec<nro::NewIpNetwork> = Vec::new();
    let mut asn_rows: Vec<nro::NewAsnAllocation> = Vec::new();
    // Persistable records seen since the last flush. The boundary is this
    // counter rather than either row buffer's length because one IPv4 record
    // can decompose into several network rows, so neither buffer tracks the
    // record count — a buffer-length boundary would make the flush cadence
    // depend on how the stream's records happen to decompose.
    let mut batched: usize = 0;

    // Registries this load actually wrote rows for. The sweep's completeness
    // guard reads it: a feed that never mentions a RIR must not have that
    // RIR's rows deleted.
    let mut touched: HashSet<Registry> = HashSet::new();

    // The newest serial already on disk, captured **before** the first flush.
    // The UPSERTs overwrite `snapshot_serial` on every row they touch, so by
    // the time the load finishes the tables no longer remember what was there
    // before it — reading the maximum later could never detect a replay.
    let stored_max = nro::max_snapshot_serial(db).await?;

    for line in reader.lines() {
        let line = line?;
        match classify(&line) {
            LineKind::Blank => continue,
            LineKind::Serial => {
                stats.skipped_serial += 1;
                continue;
            }
            LineKind::Summary => {
                stats.skipped_summary += 1;
                continue;
            }
            LineKind::Iana => {
                stats.skipped_iana += 1;
                continue;
            }
            LineKind::Unparsed => {
                stats.unparsed += 1;
                // Attribute the rejection to the registry the line names, so
                // one RIR's format break is not mistaken for global noise.
                match registry_of(&line) {
                    Some(registry) => stats.by_registry.entry(registry).or_default().unparsed += 1,
                    None => stats.unknown_unparsed += 1,
                }
                continue;
            }
            LineKind::Record(DelegationRecord::Ip {
                registry,
                cc,
                nets,
                record_date,
                status,
                reg_id,
                record_count,
            }) => {
                touched.insert(registry);
                let counts = stats.by_registry.entry(registry).or_default();
                counts.ip_records += 1;
                // A non-CIDR IPv4 record arrives already decomposed into its
                // canonical blocks; every block carries the original host count
                // so the rows tie back to one source record.
                for net in nets {
                    if net.network().is_ipv4() {
                        counts.ipv4_rows += 1;
                    } else {
                        counts.ipv6_rows += 1;
                    }
                    ip_rows.push(nro::NewIpNetwork {
                        registry,
                        reg_id: reg_id.clone(),
                        network: net,
                        cc: cc.clone(),
                        status: status.clone(),
                        record_date,
                        record_count,
                        snapshot_serial: snapshot_serial.map(str::to_string),
                    });
                }
            }
            LineKind::Record(DelegationRecord::Asn {
                registry,
                cc,
                start,
                end,
                record_date,
                status,
                reg_id,
            }) => {
                touched.insert(registry);
                stats.by_registry.entry(registry).or_default().asn_records += 1;
                asn_rows.push(nro::NewAsnAllocation {
                    registry,
                    reg_id,
                    asn_start: start,
                    asn_end: end,
                    cc,
                    status,
                    record_date,
                    snapshot_serial: snapshot_serial.map(str::to_string),
                });
            }
        }

        batched += 1;
        if batched >= batch_size {
            flush(db, &ip_rows, &asn_rows, &mut stats).await?;
            ip_rows.clear();
            asn_rows.clear();
            batched = 0;
        }
    }
    flush(db, &ip_rows, &asn_rows, &mut stats).await?;

    // Every batch is committed, so the tables now reflect this snapshot as
    // far as the feed described it: retire whatever the snapshot left out.
    stats.sweep = sweep(
        db,
        snapshot_serial,
        &touched,
        stored_max,
        max_stale_deletion_ratio,
    )
    .await?;
    Ok(stats)
}

/// Delete the rows this snapshot did not write, unless a guard says the feed
/// is too unreliable to trust that inference.
///
/// The premise is that the NRO file is a complete snapshot: a row whose
/// `snapshot_serial` is not `serial` was not described by this feed, so the
/// delegation is gone. Each guard exists because that premise fails in a way
/// that would delete good data — see [`SkipReason`]. They run cheapest-first,
/// and direction comes before volume because a backwards replay would trip
/// the volume guard too; reporting the cause beats reporting the symptom.
///
/// * `serial` — the snapshot being loaded, from the file's opening record.
/// * `touched` — the registries this load wrote rows for.
/// * `stored_max` — the newest numeric serial on disk **before this load
///   began**; it cannot be read afterwards, since the UPSERTs have already
///   rewritten `snapshot_serial` on every row they touched.
/// * `max_stale_deletion_ratio` — the largest share of either table the
///   sweep may delete (`0.0..=1.0`): `0.0` trips on any stale row, `1.0`
///   makes the guard untrippable.
///
/// # Concurrency
///
/// The pre-transaction guards are advisory — a second producer may commit
/// between a probe and the delete — so the direction check is repeated
/// *inside* the delete transaction, after [`nro::lock_sweep_tx`] has
/// excluded every other sweep. That re-check is what makes the guard set
/// actually hold: the delete re-evaluates `IS DISTINCT FROM $1` at execution
/// time, with the other producer's rows in scope. The volume guard
/// deliberately stays outside the lock — its job is telling a truncated feed
/// from a day of churn, not arbitrating between producers.
///
/// # Errors
///
/// [`StoreError::Db`] when a probe query or the delete transaction fails. A
/// failure here aborts the whole pass: the upserts are already committed and
/// will be re-converged by the next run, but a database that cannot answer
/// the guards is not one to run a destructive statement against.
async fn sweep(
    db: &Db,
    serial: Option<&str>,
    touched: &HashSet<Registry>,
    stored_max: Option<i64>,
    max_stale_deletion_ratio: f64,
) -> Result<SweepOutcome, StoreError> {
    // 1. Without a serial there is no "this snapshot", and
    //    `snapshot_serial IS DISTINCT FROM NULL` would match every row that
    //    *does* carry one — i.e. nearly the whole table.
    let Some(serial) = serial else {
        tracing::warn!("delegation sweep skipped: the feed carried no snapshot serial");
        return Ok(SweepOutcome::Skipped(SkipReason::NoSerial));
    };

    // 2. A feed missing a RIR would delete that registry's rows wholesale.
    let missing: Vec<Registry> = all_registries()
        .into_iter()
        .filter(|registry| !touched.contains(registry))
        .collect();
    if !missing.is_empty() {
        tracing::warn!(
            missing = ?missing.iter().map(Registry::as_ref).collect::<Vec<_>>(),
            "delegation sweep skipped: the feed did not cover every RIR"
        );
        return Ok(SweepOutcome::Skipped(SkipReason::IncompleteFeed));
    }

    // 3. Never sweep backwards over newer stored data: a replayed or
    //    mis-pointed file would turn "absent from the old file" into a
    //    deletion of rows the newer file still vouches for.
    if is_backwards(serial, stored_max) {
        tracing::warn!(
            serial,
            stored_max = ?stored_max,
            "delegation sweep skipped: this snapshot is older than stored data"
        );
        return Ok(SweepOutcome::Skipped(SkipReason::SerialBackwards));
    }

    // 4. A deletion this large reads as a truncated feed, not a day of churn.
    let (stale_nets, stale_asns) = nro::count_stale(db, serial).await?;
    let total_nets = nro::count_ip_networks(db).await?;
    let total_asns = nro::count_asn_allocations(db).await?;
    if over_tolerance(stale_nets, total_nets, max_stale_deletion_ratio)
        || over_tolerance(stale_asns, total_asns, max_stale_deletion_ratio)
    {
        // A zero tolerance is an operator's *intent* to stop retiring, not a
        // suspect feed; saying so keeps them from chasing a truncation that
        // does not exist. The reason stays `deletion_volume` either way —
        // the outcome is identical, and the configured ratio sits beside it
        // in the run detail.
        if max_stale_deletion_ratio == 0.0 {
            tracing::warn!(
                stale_nets,
                total_nets,
                stale_asns,
                total_asns,
                "delegation sweep disabled by configuration (max_stale_deletion_ratio = 0)"
            );
        } else {
            tracing::warn!(
                stale_nets,
                total_nets,
                stale_asns,
                total_asns,
                tolerance = max_stale_deletion_ratio,
                "delegation sweep skipped: deletion volume above tolerance"
            );
        }
        return Ok(SweepOutcome::Skipped(SkipReason::DeletionVolume));
    }

    let mut tx = db
        .pool()
        .begin()
        .await
        .map_err(|err| StoreError::Db(err.into()))?;

    // 3 again, authoritatively. Everything above ran unlocked; a newer
    // snapshot may have committed while the probes were running, and the
    // delete would happily retire its rows. Holding the advisory lock makes
    // this read and the deletes that follow one atomic decision.
    nro::lock_sweep_tx(&mut tx).await?;
    let max_now = nro::max_snapshot_serial_tx(&mut tx).await?;
    if is_backwards(serial, max_now) {
        // Dropping `tx` rolls back and releases the lock with it.
        tracing::warn!(
            serial,
            stored_max = ?max_now,
            "delegation sweep skipped: a newer snapshot landed while this one was loading"
        );
        return Ok(SweepOutcome::Skipped(SkipReason::SerialBackwards));
    }

    let (networks, asns) = nro::delete_stale_tx(&mut tx, serial).await?;
    tx.commit()
        .await
        .map_err(|err| StoreError::Db(err.into()))?;

    tracing::info!(networks, asns, "delegation sweep retired stale rows");
    Ok(SweepOutcome::Executed { networks, asns })
}

/// Whether loading `serial` would move the tables *backwards* relative to
/// `stored_max`, the newest numeric serial already on disk. A non-numeric
/// `serial` with numeric data stored is `true`: the direction cannot be
/// established, and the only safe reading of an unknowable direction over a
/// destructive delete is to refuse. Nothing numeric stored means nothing to
/// be older than, so `false`.
fn is_backwards(serial: &str, stored_max: Option<i64>) -> bool {
    match (serial.parse::<i64>(), stored_max) {
        (Ok(current), Some(max)) => current < max,
        // Direction unknowable -> unsafe.
        (Err(_), Some(_)) => true,
        // Nothing numeric stored yet.
        (_, None) => false,
    }
}

/// Whether `stale` is more than `max_ratio` of `total`; an empty table is
/// never over tolerance (there is nothing to delete).
///
/// Only a sane fraction may widen the guard: `NaN`, a negative, and anything
/// above `1.0` trip it instead. `x > NaN` is always false, and a share above
/// `1.0` is unreachable (`stale <= total`), so either would leave the final
/// comparison permanently false — the guard *disabled*, the opposite of what
/// a tolerance is for.
fn over_tolerance(stale: i64, total: i64, max_ratio: f64) -> bool {
    if total <= 0 {
        return false;
    }
    if !(0.0..=1.0).contains(&max_ratio) {
        return true;
    }
    stale as f64 / total as f64 > max_ratio
}

/// UPSERT the buffered rows in one transaction and fold the counts into `stats`.
async fn flush(
    db: &Db,
    ip_rows: &[nro::NewIpNetwork],
    asn_rows: &[nro::NewAsnAllocation],
    stats: &mut StoreStats,
) -> Result<(), StoreError> {
    if ip_rows.is_empty() && asn_rows.is_empty() {
        return Ok(());
    }
    // `begin`/`commit` speak raw `sqlx::Error`; fold them into the crate's
    // `DbError` so the `?` converts to `StoreError::Db` like the rest.
    let mut tx = db
        .pool()
        .begin()
        .await
        .map_err(|e| StoreError::Db(e.into()))?;
    let networks = nro::upsert_ip_networks_tx(&mut tx, ip_rows).await?;
    let asns = nro::upsert_asn_allocations_tx(&mut tx, asn_rows).await?;
    tx.commit().await.map_err(|e| StoreError::Db(e.into()))?;

    stats.networks_upserted += networks as usize;
    stats.asns_upserted += asns as usize;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_routes_blank_lines() {
        // GIVEN empty and whitespace-only lines
        // WHEN classified
        // THEN they are Blank (and contribute nothing)
        assert_eq!(classify(""), LineKind::Blank);
        assert_eq!(classify("   "), LineKind::Blank);
        assert_eq!(classify("\t "), LineKind::Blank);
    }

    #[test]
    fn classify_routes_skipped_record_kinds() {
        // GIVEN the serial / summary / IANA record kinds
        // WHEN classified
        // THEN each lands in its own skip bucket
        assert_eq!(
            classify("2|nro|20261108|775178|19821213|20261108|+0000"),
            LineKind::Serial
        );
        assert_eq!(classify("nro|*|asn|*|117676|summary"), LineKind::Summary);
        assert_eq!(
            classify("iana|ZZ|asn|0|1|20140311|reserved|ietf|iana"),
            LineKind::Iana
        );
    }

    #[test]
    fn classify_routes_a_delegation_record() {
        // GIVEN a real RIR delegation line
        // WHEN classified
        // THEN it carries the parsed record
        let line = "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A91872ED|e-stats";
        assert!(matches!(classify(line), LineKind::Record(_)));
    }

    #[test]
    fn classify_flags_unparseable_and_unknown_registry_lines() {
        // GIVEN a truncated line and one whose registry is not a known RIR
        // WHEN classified
        // THEN both are Unparsed rather than silently dropped
        assert_eq!(classify("arin|US|ipv4"), LineKind::Unparsed);
        assert_eq!(
            classify("badreg|US|ipv4|1.0.0.0|256|20010101|assigned|x|e-stats"),
            LineKind::Unparsed
        );
    }

    #[test]
    fn over_tolerance_tracks_the_supplied_share() {
        // GIVEN a 5% tolerance
        // WHEN stale rows are at or below it
        // THEN the volume guard stays down
        assert!(!over_tolerance(0, 100, 0.05));
        assert!(!over_tolerance(5, 100, 0.05));
        // AND above it, the guard trips
        assert!(over_tolerance(6, 100, 0.05));
        assert!(over_tolerance(95, 100, 0.05));
    }

    #[test]
    fn the_tolerance_is_the_parameter_not_a_constant() {
        // GIVEN the same numbers and a different tolerance
        // WHEN the share is re-evaluated
        // THEN the guard follows the supplied value, so the CLI flag really
        // does move the line
        assert!(over_tolerance(20, 100, 0.05));
        assert!(!over_tolerance(20, 100, 0.25));
        assert!(over_tolerance(21, 100, 0.2));
    }

    #[test]
    fn a_zero_tolerance_retires_nothing() {
        // GIVEN a tolerance of zero — the "disable the sweep" setting
        // WHEN any row at all is stale
        // THEN the guard trips, so nothing gets deleted
        assert!(over_tolerance(1, 100, 0.0));
        assert!(over_tolerance(100, 100, 0.0));
        // AND with nothing stale there is nothing to trip on
        assert!(!over_tolerance(0, 100, 0.0));
    }

    #[test]
    fn a_full_tolerance_removes_the_volume_guard() {
        // GIVEN a tolerance of one: the whole table may go
        // WHEN the whole table is stale
        // THEN the volume guard no longer trips (the other guards still apply)
        assert!(!over_tolerance(100, 100, 1.0));
        assert!(!over_tolerance(99, 100, 1.0));
    }

    #[test]
    fn an_empty_table_is_never_over_tolerance() {
        // GIVEN nothing stored, the division would be undefined
        // WHEN the guard is asked about it under any tolerance
        // THEN it reports no risk (there is nothing to delete)
        assert!(!over_tolerance(0, 0, 0.05));
        assert!(!over_tolerance(0, 0, 0.0));
    }

    #[test]
    fn an_insan_tolerance_fails_safe_by_deleting_nothing() {
        // GIVEN a tolerance that is not a usable fraction
        // WHEN the guard is asked about a fully stale table
        // THEN it trips: `x > NaN` is always false and a share above 1.0 is
        // unreachable, so either would silently *disable* the guard
        assert!(over_tolerance(100, 100, f64::NAN));
        assert!(over_tolerance(100, 100, -0.5));
        assert!(over_tolerance(100, 100, f64::NEG_INFINITY));
        // AND the upper side fails safe too — `> 1.0` is not "a very
        // generous tolerance", it is a guard that can never trip
        assert!(over_tolerance(100, 100, 1.000_001));
        assert!(over_tolerance(100, 100, 1.5));
        assert!(over_tolerance(1, 100, 1.5));
        assert!(over_tolerance(100, 100, f64::INFINITY));
        // AND an empty table is still nothing to delete
        assert!(!over_tolerance(0, 0, f64::NAN));
        assert!(!over_tolerance(0, 0, 1.5));
    }

    #[test]
    fn the_in_band_endpoints_still_behave_as_documented() {
        // GIVEN the fix widened the sanity check to the closed unit interval
        // WHEN the intended endpoints are re-checked
        // THEN neither one changed behaviour: 1.0 stays untrippable and 0.0
        // stays maximally strict, only values *outside* the interval moved
        assert!(!over_tolerance(100, 100, 1.0));
        assert!(!over_tolerance(0, 100, 0.0));
        assert!(over_tolerance(1, 100, 0.0));
        // AND -0.0 is just zero: any stale row trips
        assert!(over_tolerance(1, 100, -0.0));
    }

    #[test]
    fn registry_of_names_the_line_owning_rir() {
        // GIVEN lines whose first field is a known RIR handle
        // WHEN the attribution helper reads them
        // THEN each names its registry, whatever else is wrong with the line
        assert_eq!(registry_of("arin|US|ipv4"), Some(Registry::Arin));
        assert_eq!(
            registry_of("ripencc|DE|ipv6|2001:db8::|32|20100101|assigned|x|e-stats"),
            Some(Registry::Ripencc)
        );
        assert_eq!(registry_of("afrinic|ZZ|asn|1|1"), Some(Registry::Afrinic));
    }

    #[test]
    fn registry_of_names_nothing_for_an_unknown_or_absent_handle() {
        // GIVEN a line from an unknown registry, a line with no field at all,
        // and an empty line
        // WHEN the attribution helper reads them
        // THEN none claims a registry — they belong in the unknown bucket
        assert_eq!(
            registry_of("badreg|US|ipv4|1.0.0.0|256|20010101|assigned|x|e-stats"),
            None
        );
        assert_eq!(registry_of("summary"), None);
        assert_eq!(registry_of(""), None);
        // AND the handle must be the whole first field: a prefix match is not
        // an attribution
        assert_eq!(registry_of("arin-extra|US|ipv4"), None);
        // AND attribution is case-exact, so a feed that switched to uppercase
        // handles dumps into the unknown bucket rather than misattributing —
        // fail-visible, which is the right direction
        assert_eq!(registry_of("ARIN|US|ipv4"), None);
        assert_eq!(registry_of("RipeNcc|DE|ipv6"), None);
    }

    #[test]
    fn a_registry_named_summary_line_is_skipped_before_any_attribution() {
        // GIVEN a summary record that names a real RIR in field 0 — the one
        // skipped shape `registry_of` would claim if it ever saw it
        let line = "arin|*|asn|*|5|summary";
        // WHEN classified, and when the attribution helper reads the same line
        // THEN classify routes it to Summary before any parse is attempted,
        // so the unparsed arm — the only caller of `registry_of` — never
        // sees it
        assert_eq!(classify(line), LineKind::Summary);
        // AND the helper *would* have claimed it for arin: the classify
        // ordering is the guarantee here, not the helper being conservative
        assert_eq!(registry_of(line), Some(Registry::Arin));
    }

    #[test]
    fn skip_reasons_have_stable_detail_tokens() {
        // GIVEN each skip reason
        // WHEN rendered for the run detail JSON
        // THEN the tokens are the stable snake_case names ops keys on
        assert_eq!(SkipReason::NoSerial.as_str(), "no_serial");
        assert_eq!(SkipReason::IncompleteFeed.as_str(), "incomplete_feed");
        assert_eq!(SkipReason::SerialBackwards.as_str(), "serial_backwards");
        assert_eq!(SkipReason::DeletionVolume.as_str(), "deletion_volume");
    }

    #[test]
    fn a_lower_serial_is_backwards_and_a_higher_one_is_not() {
        // GIVEN data stored at serial 200
        // WHEN compared against a lower / equal / higher serial
        // THEN only the lower one reads as running backwards
        assert!(is_backwards("100", Some(200)));
        assert!(!is_backwards("200", Some(200)));
        assert!(!is_backwards("300", Some(200)));
    }

    #[test]
    fn nothing_stored_cannot_be_been_newer() {
        // GIVEN an empty (or serial-less) database
        // WHEN compared against any numeric serial
        // THEN there is nothing to be older than
        assert!(!is_backwards("100", None));
        assert!(!is_backwards("999999", None));
    }

    #[test]
    fn an_unparseable_serial_over_numeric_data_is_unsafe() {
        // GIVEN numeric data on disk and a serial that is not a number
        // WHEN asked whether the load runs backwards
        // THEN yes: the direction is unknowable, and unknowable over a
        // destructive delete means refuse
        assert!(is_backwards("not-a-serial", Some(200)));
        // AND with nothing numeric stored, the same serial is harmless
        assert!(!is_backwards("not-a-serial", None));
    }
}
