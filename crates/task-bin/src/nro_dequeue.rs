//! Dequeue pipeline for the `nro-dequeue` support binary.
//!
//! Drains the durable Postgres job queue produced by `nro-enqueue` and, for
//! every IP delegation record, issues an RDAP query through `icann-rdap-client`
//! (resolved via the IANA bootstrap), UPSERTs the JSON response into
//! [`db::results`], and — when the response advertises an RFC 9877 *geofeed*
//! link — downloads that geofeed and stores it alongside.
//!
//! The design notes — claim/lease model, geofeed claim axes, per-stage error
//! attribution, serve mode, drain-edge sweep and hourly metrics — live in
//! `crates/task-bin/src/README.md#nro-dequeue`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use db::geofeed_errors::{self, GeofeedErrorKind, GeofeedErrorSeverity, NewGeofeedError};
use db::rdap_errors::{self, NewRdapError, RdapErrorKind, RdapErrorSeverity};
use db::{Db, geofeed, metrics, queue, results, results::Registry, task_runs};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use icann_rdap_client::RdapClientError;
use icann_rdap_client::http::Client as RdapClient;
use icann_rdap_client::prelude::{MemoryBootstrapStore, QueryType, rdap_bootstrapped_request};
use icann_rdap_common::prelude::RdapResponse;
use icann_rdap_common::response::RdapResponseError;
use ipnet::IpNet;
use thiserror::Error;

use crate::geofeed::{GeofeedReport, same_family_ordered, validate_geofeed};
use crate::nro::should_skip_line;
use crate::shutdown::Shutdown;
use crate::stale;

/// The RFC 9877 link relation type that marks a geofeed link.
const GEOFEED_REL: &str = "geofeed";

/// Errors that abort the whole dequeue run (as opposed to per-item failures,
/// which are logged, counted and retried — unless they are permanent, in
/// which case they are not retried).
#[derive(Debug, Error)]
pub enum DequeueError {
    /// A queue read/claim/mark operation failed.
    #[error("database error: {0}")]
    Db(#[from] db::DbError),
    /// The rate/burst passed to the limiter (sourced from [`DequeueConfig`])
    /// is zero.
    #[error("invalid rate limit configuration: {0}")]
    RateLimit(#[from] RateLimitError),
}

/// Running counts for a single dequeue pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DequeueStats {
    /// IP records that reached the query stage.
    pub processed: usize,
    /// RDAP queries that returned successfully.
    pub queried: usize,
    /// RDAP result rows stored.
    pub saved: usize,
    /// Geofeed files downloaded and stored.
    pub geofeeds: usize,
    /// Geofeed entry rows persisted (valid lines across all stored feeds).
    pub geofeed_rows: usize,
    /// Stored feeds whose derived entry set hashed identically to the set
    /// already on the result row, so the entry rewrite was skipped.
    ///
    /// The `geofeed_*`/`sig_*` claim counters are tallied from the derived set
    /// at parse time, so on a skip they still reflect the feed's lines while
    /// `geofeed_rows` counts only rows actually written.
    pub geofeed_unchanged: usize,
    /// Addresses whose first non-empty derived entry set was stored this pass.
    pub geofeeds_new: usize,
    /// Addresses whose existing non-empty derived entry set was replaced by a
    /// different non-empty set.
    pub geofeeds_changed: usize,
    /// Addresses whose existing non-empty derived entry set was replaced by an
    /// empty set.
    pub geofeeds_cleared: usize,
    /// Persisted lines whose prefix is wholly inside the query network.
    pub geofeed_contained: usize,
    /// Persisted lines whose prefix overlaps the query network but spills out.
    pub geofeed_partially_overclaimed: usize,
    /// Persisted lines whose prefix is wholly outside the query network.
    pub geofeed_overclaimed: usize,
    /// Persisted lines with no comparable query network (not an ip-network query).
    pub geofeed_not_applicable: usize,
    /// Downloaded geofeed files that failed RFC 8805 validation (not
    /// stored). The RDAP result is still stored, but the item fails
    /// permanently — see [`Self::failed_permanent`].
    pub geofeeds_invalid: usize,
    /// Persisted lines that needed a recoverable-error repair to pass strict
    /// RFC 8805 validation (a subset of [`Self::geofeed_rows`]).
    pub geofeed_lines_recovered: usize,
    /// Synthetic `geofeed_entries` rows added beyond one-per-line: the
    /// extra CIDR blocks a `start - end` range repair decomposed into
    /// (each line's own row carries the first block).
    pub geofeed_entries_synthesized: usize,
    /// `geofeed_errors` rows persisted by this pass: fetch failures,
    /// file-level and per-line parse problems, and repair warnings.
    ///
    /// Counted on every write path, including the fetch-failure path whose
    /// item never reaches the result store.
    pub geofeed_error_rows: usize,
    /// `rdap_errors` rows persisted by this pass: RDAP-query failures
    /// (transport/bootstrap, bad status including 404, unparseable body).
    ///
    /// Counted on the failure paths (which never reach the result store)
    /// and on the success path's clear (which inserts nothing).
    pub rdap_error_rows: usize,
    /// Downloaded geofeed files that carried a well-formed RFC 9632 RPKI
    /// signature (stored on the result row).
    pub geofeeds_signed: usize,
    /// Persisted lines whose prefix is wholly inside the feed's signature range.
    pub sig_contained: usize,
    /// Persisted lines whose prefix overlaps the signature range but spills out.
    pub sig_partially_overclaimed: usize,
    /// Persisted lines whose prefix is wholly outside the signature range.
    pub sig_overclaimed: usize,
    /// Persisted lines from an unsigned feed (no signature range to compare).
    pub sig_not_applicable: usize,
    /// Signed feeds whose signature range lies wholly inside the query network.
    ///
    /// Counted once per signed feed, not per line, so the four `sig_query_*`
    /// counters sum to [`Self::geofeeds_signed`].
    pub sig_query_contained: usize,
    /// Signed feeds whose signature range overlaps the query network but spills
    /// outside it.
    pub sig_query_partially_overclaimed: usize,
    /// Signed feeds whose signature range lies wholly outside the query network.
    pub sig_query_overclaimed: usize,
    /// Signed feeds whose RDAP response carried no comparable ip-network range,
    /// so the signature could not be placed against the query.
    pub sig_query_not_applicable: usize,
    /// AS-number (`asn`/`autnum`) records discarded.
    ///
    /// Expected to stay `0`: `nro-enqueue` no longer queues AS numbers. A
    /// nonzero count means rows were queued by an older binary or replayed by
    /// hand.
    pub discarded_asn: usize,
    /// Serial / summary / iana records skipped.
    pub skipped: usize,
    /// RDAP queries answered 404: the object is permanently absent, so the job
    /// is finished with nothing stored and no retry consumed.
    pub not_found: usize,
    /// Items that failed at any stage. This is the total of the four
    /// stage-specific counters below, so a consumer that only cares "did
    /// anything fail" can keep reading this one field.
    pub failed: usize,
    /// Items whose RDAP request itself failed — a bootstrap error, a transport
    /// failure, an unparseable body, or a body that is not a valid RDAP
    /// document. A nonzero count here means the RDAP side could not be reached
    /// or trusted at all.
    pub rdap_failed: usize,
    /// Items whose RDAP request completed but answered a status that is not a
    /// storable answer (a non-2xx other than 404). The server was reachable and
    /// simply refused — a rate limit or an outage on their side.
    pub rdap_status_failed: usize,
    /// Items whose advertised geofeed could not be downloaded (transport,
    /// non-2xx, or a truncated body). The RDAP query itself succeeded, but the
    /// whole item is retried, so its result is not stored either.
    pub geofeed_failed: usize,
    /// Items whose response could not be serialized or persisted (the result
    /// row or its geofeed entries). The network work succeeded; the database
    /// step did not.
    pub store_failed: usize,
    /// Items whose failure is permanent — the job goes terminal immediately
    /// instead of consuming the retry ladder. A subset of [`Self::failed`]:
    /// every permanent failure is also tallied under its stage.
    pub failed_permanent: usize,
    /// Stale `rdap_results` rows deleted by drain-edge sweeps (see
    /// [`crate::stale`]).
    pub stale_results_deleted: u64,
    /// `geofeed_entries` rows removed by `ON DELETE CASCADE` with those
    /// deleted results.
    pub stale_entries_cascaded: u64,
    /// `geofeed_errors` rows deleted by those sweeps (on the errors' own
    /// staleness predicate, not by cascade).
    pub stale_geofeed_errors_deleted: u64,
    /// `rdap_errors` rows deleted by those sweeps (on the errors' own
    /// staleness predicate, not by cascade).
    pub stale_rdap_errors_deleted: u64,
    /// Drain-edge sweeps that stood down on a guard, or failed outright
    /// (the reason is on the log; the drain continues either way).
    pub stale_sweep_skips: usize,
}

/// Which stage of the pipeline a per-item failure came from, so the summary can
/// tell "the RIR's RDAP is down" from "one geofeed host refuses connections"
/// instead of lumping both into [`DequeueStats::failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureStage {
    /// The RDAP request itself: bootstrap, transport, an unparseable body, or
    /// a body that is not a valid RDAP document.
    Rdap,
    /// RDAP answered, but with a status that is not a storable answer (a
    /// non-2xx other than 404, which is [`ItemOutcome::NotFound`]).
    RdapStatus,
    /// Downloading an advertised geofeed: transport, non-2xx, or a truncated
    /// body.
    Geofeed,
    /// Serializing the response and/or persisting the result row and its
    /// geofeed entries.
    Store,
}

impl std::fmt::Display for FailureStage {
    /// The stable counter-suffix name (`rdap`, `rdap_status`, `geofeed`,
    /// `store`), also emitted as the `stage` field on failure log lines.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Rdap => "rdap",
            Self::RdapStatus => "rdap_status",
            Self::Geofeed => "geofeed",
            Self::Store => "store",
        };
        f.write_str(name)
    }
}

impl DequeueStats {
    /// The four stage counters summed — by construction equal to
    /// [`Self::failed`].
    fn stage_total(&self) -> usize {
        self.rdap_failed + self.rdap_status_failed + self.geofeed_failed + self.store_failed
    }

    /// Tally a per-item failure under the stage that produced it.
    ///
    /// [`Self::failed`] stays the total, so existing consumers of it are
    /// unaffected by the split. Permanent failures additionally bump
    /// [`Self::failed_permanent`] but still count under their stage.
    ///
    /// Public so non-queue callers driving [`process_ip`] directly (e.g.
    /// `geofeed-query`) can attribute their failures the same way
    /// `dequeue_all` does — `process_ip` itself never touches `failed`.
    pub fn count_failure(&mut self, stage: FailureStage, permanent: bool) {
        self.failed += 1;
        if permanent {
            self.failed_permanent += 1;
        }
        match stage {
            FailureStage::Rdap => self.rdap_failed += 1,
            FailureStage::RdapStatus => self.rdap_status_failed += 1,
            FailureStage::Geofeed => self.geofeed_failed += 1,
            FailureStage::Store => self.store_failed += 1,
        }
        debug_assert_eq!(
            self.failed,
            self.stage_total(),
            "the stage counters must always sum to `failed`"
        );
    }
}

impl std::ops::AddAssign for DequeueStats {
    /// Fold another pass's counts into `self` (used to aggregate the per-registry
    /// workers' stats into one process-level total).
    fn add_assign(&mut self, o: Self) {
        self.processed += o.processed;
        self.queried += o.queried;
        self.saved += o.saved;
        self.geofeeds += o.geofeeds;
        self.geofeed_rows += o.geofeed_rows;
        self.geofeed_unchanged += o.geofeed_unchanged;
        self.geofeeds_new += o.geofeeds_new;
        self.geofeeds_changed += o.geofeeds_changed;
        self.geofeeds_cleared += o.geofeeds_cleared;
        self.geofeed_contained += o.geofeed_contained;
        self.geofeed_partially_overclaimed += o.geofeed_partially_overclaimed;
        self.geofeed_overclaimed += o.geofeed_overclaimed;
        self.geofeed_not_applicable += o.geofeed_not_applicable;
        self.geofeeds_invalid += o.geofeeds_invalid;
        self.geofeed_lines_recovered += o.geofeed_lines_recovered;
        self.geofeed_entries_synthesized += o.geofeed_entries_synthesized;
        self.geofeed_error_rows += o.geofeed_error_rows;
        self.rdap_error_rows += o.rdap_error_rows;
        self.geofeeds_signed += o.geofeeds_signed;
        self.sig_contained += o.sig_contained;
        self.sig_partially_overclaimed += o.sig_partially_overclaimed;
        self.sig_overclaimed += o.sig_overclaimed;
        self.sig_not_applicable += o.sig_not_applicable;
        self.sig_query_contained += o.sig_query_contained;
        self.sig_query_partially_overclaimed += o.sig_query_partially_overclaimed;
        self.sig_query_overclaimed += o.sig_query_overclaimed;
        self.sig_query_not_applicable += o.sig_query_not_applicable;
        self.discarded_asn += o.discarded_asn;
        self.skipped += o.skipped;
        self.not_found += o.not_found;
        self.failed += o.failed;
        self.rdap_failed += o.rdap_failed;
        self.rdap_status_failed += o.rdap_status_failed;
        self.geofeed_failed += o.geofeed_failed;
        self.store_failed += o.store_failed;
        self.failed_permanent += o.failed_permanent;
        self.stale_results_deleted += o.stale_results_deleted;
        self.stale_entries_cascaded += o.stale_entries_cascaded;
        self.stale_geofeed_errors_deleted += o.stale_geofeed_errors_deleted;
        self.stale_rdap_errors_deleted += o.stale_rdap_errors_deleted;
        self.stale_sweep_skips += o.stale_sweep_skips;
        debug_assert!(
            self.failed_permanent <= self.failed,
            "the permanent subset must never exceed the failed total"
        );
    }
}

/// What a queued line resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemKind {
    /// Not a queryable IP record (serial / summary / iana / malformed).
    Skip,
    /// An AS-number record — discarded, never queried.
    ///
    /// `nro-enqueue` filters these out before queueing, so reaching this arm
    /// means the row came from an older binary or a manual replay.
    Asn,
    /// An IPv4 or IPv6 delegation record.
    Ip {
        /// The RIR registry field (rate-limit / bucket key).
        registry: Registry,
        /// The start address parsed from the record.
        addr: IpAddr,
    },
}

/// Classify one pipe-delimited NRO record into a [`ItemKind`].
///
/// Field layout (extended stats): `registry|country|type|start|count|…`, so
/// the type is field 2 and the start address is field 3.
///
/// The registry (field 0) must parse to a known [`Registry`]; a record whose
/// registry is not one of the five RIRs is treated as `Skip` (it cannot be
/// stored against the `rir_registry` enum column).
pub fn classify_line(line: &str) -> ItemKind {
    if should_skip_line(line) {
        return ItemKind::Skip;
    }
    let fields: Vec<&str> = line.split('|').collect();
    if fields.len() < 4 {
        return ItemKind::Skip;
    }
    let Ok(registry) = fields[0].parse::<Registry>() else {
        return ItemKind::Skip;
    };
    match fields[2] {
        "asn" | "autnum" => ItemKind::Asn,
        "ipv4" => match fields[3].parse::<Ipv4Addr>() {
            Ok(addr) => ItemKind::Ip {
                registry,
                addr: IpAddr::V4(addr),
            },
            Err(_) => ItemKind::Skip,
        },
        "ipv6" => match fields[3].parse::<Ipv6Addr>() {
            Ok(addr) => ItemKind::Ip {
                registry,
                addr: IpAddr::V6(addr),
            },
            Err(_) => ItemKind::Skip,
        },
        _ => ItemKind::Skip,
    }
}

/// The delegated network a payload record describes, as a start/end pair.
///
/// The record carries the block size alongside the start address (a
/// **count** for `ipv4`, a **prefix length** for `ipv6`); this
/// reconstructs the full `[start, end]` so a query failure can be keyed
/// to the whole network (see `record_rdap_failure`).
///
/// Returns `None` when the record is not an IP record, field 4 is
/// unparseable, or the computed end would overflow the address family —
/// the caller then falls back to the degenerate one-address range. The
/// returned pair is always same-family and ordered (`start <= end`).
fn delegated_range(line: &str) -> Option<(IpAddr, IpAddr)> {
    let f: Vec<&str> = line.split('|').collect();
    if f.len() < 5 {
        return None;
    }
    match f[2] {
        "ipv4" => {
            let start: Ipv4Addr = f[3].parse().ok()?;
            let count: u32 = f[4].parse().ok()?;
            if count == 0 {
                return None;
            }
            // Widen to u64 so `start + count - 1` cannot wrap a u32; a
            // block that runs off the end of the v4 space is rejected
            // rather than silently clamped.
            let start_u = u64::from(u32::from(start));
            let end_u = start_u.checked_add(u64::from(count) - 1)?;
            if end_u > u64::from(u32::MAX) {
                return None;
            }
            #[allow(clippy::cast_possible_truncation)] // guarded by the <= u32::MAX check above
            let end = Ipv4Addr::from(end_u as u32);
            Some((IpAddr::V4(start), IpAddr::V4(end)))
        }
        "ipv6" => {
            let start: Ipv6Addr = f[3].parse().ok()?;
            let prefix: u8 = f[4].parse().ok()?;
            // `trunc()` clears any host bits so the stored start is the
            // canonical network address; `broadcast()` is the block's last
            // address, always `>=` the network.
            let net = IpNet::new(IpAddr::V6(start), prefix).ok()?.trunc();
            Some((net.network(), net.broadcast()))
        }
        _ => None,
    }
}

/// Extract the RFC 9877 geofeed URL from an RDAP response, if present.
///
/// Per RFC 9877 the geofeed is a link object with `rel = "geofeed"` on the
/// IP network object; the typed model preserves `links`, so no raw-JSON
/// scraping is needed.
pub fn geofeed_href(rdap: &RdapResponse) -> Option<String> {
    match rdap {
        RdapResponse::Network(network) => network
            .object_common
            .links
            .as_deref()?
            .iter()
            // Case-insensitive: RFC 9877 defines the lowercase `geofeed` rel,
            // but RDAP is JSON on the open internet.
            .find(|link| {
                link.rel
                    .as_deref()
                    .is_some_and(|rel| rel.eq_ignore_ascii_case(GEOFEED_REL))
            })
            .and_then(|link| link.href.clone()),
        _ => None,
    }
}

/// Extract the IP network of the RDAP query as a start/end address pair.
///
/// Only an `ip network` response whose `startAddress` and `endAddress` are both
/// present, parse to addresses of the *same* family, and are ordered
/// (`start <= end`) yields a range. Anything else — a non-network response, a
/// network with missing/unparseable bounds, or a malformed (mixed-family or
/// inverted) range — returns `None`, which [`geofeed::classify_prefix`] maps
/// to [`geofeed::GeofeedClaim::NotApplicable`].
///
/// The range is returned as a pair rather than an `IpNet` because an RDAP
/// network need not be CIDR-aligned (e.g. `192.0.2.1`–`192.0.2.200`), which a
/// `IpNet` cannot represent.
///
/// The `startAddress`/`endAddress` values are authoritative: the declared
/// `ipVersion` field is not cross-checked against them (the addresses are what
/// the containment comparison operates on).
pub fn query_network(rdap: &RdapResponse) -> Option<(IpAddr, IpAddr)> {
    let RdapResponse::Network(network) = rdap else {
        return None;
    };
    let start = network.start_address()?.parse::<IpAddr>().ok()?;
    let end = network.end_address()?.parse::<IpAddr>().ok()?;
    // Reject mixed-family and inverted ranges as undeterminable (the same
    // discipline the geofeed validator applies to a signature's declared range).
    same_family_ordered(start, end).then_some((start, end))
}

/// The host portion of a URL (scheme and path stripped).
fn host_of(url: &str) -> &str {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
}

/// Infer the [`Registry`] that serves a given RDAP host.
///
/// The registry name maps 1:1 to the RIR's RDAP host in practice
/// (`rdap.arin.net` → ARIN, `rdap.ripe.net` → RIPE NCC, …). Matching is
/// per DNS label (an exact label equal to the RIR token), not a substring,
/// so an incidental `arin`/`ripe` inside a longer label
/// (`calarin.example.net`, `ripened-host.example`) never misresolves.
/// Returns `None` for a host that names no RIR (a mirror, a proxy, a test
/// server), letting the caller fall back to an explicit override.
pub fn registry_from_host(host: &str) -> Option<Registry> {
    let host = host.to_ascii_lowercase();
    [
        ("arin", Registry::Arin),
        ("ripe", Registry::Ripencc),
        ("ripencc", Registry::Ripencc),
        ("apnic", Registry::Apnic),
        ("lacnic", Registry::Lacnic),
        ("afrinic", Registry::Afrinic),
    ]
    .into_iter()
    .find(|(token, _)| host.split('.').any(|label| label == *token))
    .map(|(_, registry)| registry)
}

/// Errors from building a [`HostRateLimiter`] with an impossible rate/burst
/// combination. (CLI-level validation of `--rate-limit` / `NRO_RATE_LIMITS`
/// entries lives in the binary's clap value parsers, not here.)
#[derive(Debug, Error)]
pub enum RateLimitError {
    /// `requests_per_min` was zero.
    #[error("requests_per_min must be at least 1")]
    ZeroRate,
    /// `burst` was zero.
    #[error("burst must be at least 1")]
    ZeroBurst,
}

/// Build the governor quota: `requests_per_min` cells/minute with a bucket
/// capacity of `burst` cells.
fn quota_for(requests_per_min: u32, burst: u32) -> Result<Quota, RateLimitError> {
    let rate = NonZeroU32::new(requests_per_min).ok_or(RateLimitError::ZeroRate)?;
    let burst = NonZeroU32::new(burst).ok_or(RateLimitError::ZeroBurst)?;
    Ok(Quota::per_minute(rate).allow_burst(burst))
}

/// Per-host token-bucket rate limiter backed by `governor` (GCRA).
///
/// Each host gets a bucket holding `burst` cells, refilled at
/// `requests_per_min` cells/minute. [`wait_for`](Self::wait_for) blocks until
/// a cell is available, so a host may burst up to `burst` queries instantly
/// and then settles to the sustained rate.
///
/// The limiter is `Send + Sync` and cheap to share by reference; a single
/// instance tracks every host seen (keyed by the host string).
#[derive(Debug)]
pub struct HostRateLimiter {
    limiter: DefaultKeyedRateLimiter<String>,
}

impl HostRateLimiter {
    /// Create a limiter with the given sustained rate and burst capacity.
    pub fn new(requests_per_min: u32, burst: u32) -> Result<Self, RateLimitError> {
        Ok(Self {
            limiter: RateLimiter::keyed(quota_for(requests_per_min, burst)?),
        })
    }

    /// Sleep until `host` has a token, then consume it.
    pub async fn wait_for(&self, host: &str) {
        self.limiter.until_key_ready(&host.to_string()).await;
    }
}

/// A fully-resolved (rate, burst) pair for one registry's limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitSpec {
    /// Sustained requests per minute.
    pub requests_per_min: u32,
    /// Token-bucket burst capacity.
    pub burst: u32,
}

/// A per-registry override parsed from `--rate-limit` / `NRO_RATE_LIMITS`.
///
/// `burst` is optional: `REG=RPM` overrides only the rate (the burst falls back
/// to the global default); `REG=RPM/BURST` overrides both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitOverride {
    /// Sustained requests per minute.
    pub requests_per_min: u32,
    /// Burst capacity, if the entry specified one.
    pub burst: Option<u32>,
}

/// The effective rate for `registry`: its override (with the burst falling back
/// to the global burst when the override omitted it) else the global default.
pub fn effective_for(
    map: &HashMap<Registry, RateLimitOverride>,
    registry: Registry,
    global: RateLimitSpec,
) -> RateLimitSpec {
    match map.get(&registry) {
        Some(ov) => RateLimitSpec {
            requests_per_min: ov.requests_per_min,
            burst: ov.burst.unwrap_or(global.burst),
        },
        None => global,
    }
}

/// Tunables for a dequeue run.
pub struct DequeueConfig {
    /// Sustained queries per host per minute (token-bucket refill rate).
    ///
    /// This is the **resolved** value for the worker's registry (see
    /// [`effective_for`]), not a raw CLI flag.
    pub requests_per_min: u32,
    /// Token-bucket burst capacity per host (resolved for the worker's registry).
    pub burst: u32,
    /// How long a claimed job's lease is held before it becomes reclaimable.
    ///
    /// The lease is renewed after the registry rate-limit wait, but a claimed
    /// row also covers the RDAP query, the geofeed host's rate-limit wait
    /// (up to `60s / requests_per_min` when that bucket is drained) and the
    /// geofeed download. Choose a lease comfortably larger than that total,
    /// otherwise a slow item can be re-claimed mid-processing.
    pub lease: Duration,
    /// Attempts allowed before a failing job goes terminal `failed`.
    pub max_attempts: i32,
    /// Backoff applied when a failed job is requeued (its next-claim lease).
    pub retry_backoff: Duration,
    /// Max jobs claimed per round (one per partition, up to this cap).
    pub claim_batch: i64,
    /// When `true`, skip all network + stores (exercise scheduling only).
    pub dry_run: bool,
    /// Stop after processing this many IP records (caps a run for testing; the
    /// rest of the queue is left pending). `None` = drain all.
    pub max_items: Option<usize>,
    /// Idle poll interval when the queue is empty.
    ///
    /// `None` drains the queue and exits (one-shot mode). `Some(d)` runs as a
    /// persistent worker: an empty round sleeps `d` and re-checks instead of
    /// exiting, waking early if [`Shutdown`] fires.
    pub idle_poll: Option<Duration>,
    /// The `task_runs` row id to heartbeat each round, or `None` to skip
    /// reporting.
    ///
    /// When set, each round bumps the row's heartbeat and flips its status:
    /// [`task_runs::TaskRunStatus::Idle`] after an empty claim,
    /// [`task_runs::TaskRunStatus::Running`] after a productive one. This is the
    /// signal `nro-enqueue` reads to decide whether the worker has drained.
    pub run_id: Option<i64>,
    /// The registry this worker serves.
    ///
    /// The drain-edge stale sweep scopes its staleness check and delete to
    /// this registry's rows (see [`crate::stale`]); it is the same registry
    /// the worker's `topic` was derived from.
    pub registry: Registry,
    /// The drain-edge stale sweep, or `None` to disable it.
    ///
    /// When set, the worker runs [`crate::stale::sweep_registries`] for its
    /// own registry each time a productive round is followed by an empty one
    /// — the moment the queue has drained — before parking idle. A dry-run
    /// round or a triggered shutdown suppresses the sweep; a sweep failure is
    /// logged and counted as a skip, never fatal to the drain.
    pub stale_sweep: Option<stale::SweepConfig>,
    /// Hourly rate measurement, or `None` to record nothing.
    ///
    /// When set, the worker closes one [`db::metrics`] row per UTC hour for its
    /// registry at the points it already heartbeats, and prunes its own rows
    /// past [`MetricsConfig::keep_days`] as each hour closes. Suppressed by
    /// `dry_run`; a write failure is logged and swallowed exactly like a failed
    /// heartbeat, so losing the measurement can never abort a drain.
    pub metrics: Option<MetricsConfig>,
}

/// Per-hour measurement settings for one dequeue worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsConfig {
    /// Days of this registry's hourly rows to keep. Each time the worker closes
    /// an hour it deletes its own registry's rows older than this, so the table
    /// holds a rolling window with no separate purge job.
    pub keep_days: u64,
}

/// Drain one per-registry `topic` and process every IP record. When
/// `config.idle_poll` is `Some`, an empty round sleeps for that interval and
/// re-checks instead of returning, so the call runs until `shutdown` fires;
/// the shutdown path releases claimed-but-unstarted rows back to `pending`
/// and lets the one in-flight item finish, so no row is left stuck `running`.
///
/// Per-item RDAP or store failures do **not** abort the run: they are
/// logged with the RDAP query URL and the failing [`FailureStage`], counted
/// in [`DequeueStats::failed`] and its stage counter, persisted to
/// `queue_jobs.last_error` (URL included) and retried with backoff. A 404
/// is not a failure: it ends the job immediately, counted in
/// [`DequeueStats::not_found`]. A *permanent* failure (an unparseable RDAP
/// body, a 401/403/405/406/410 status, a 404 on an advertised geofeed,
/// or an advertised feed with no parseable lines) also ends the job
/// immediately — terminal `failed` with `last_error`
/// recorded, no retries consumed — counted in
/// [`DequeueStats::failed_permanent`].
pub async fn dequeue_all(
    db: &Db,
    topic: &str,
    client: &RdapClient,
    store: &MemoryBootstrapStore,
    geofeed_client: &reqwest::Client,
    config: &DequeueConfig,
    shutdown: &Shutdown,
) -> Result<DequeueStats, DequeueError> {
    let mut stats = DequeueStats::default();
    let limiter = HostRateLimiter::new(config.requests_per_min, config.burst)?;
    // Jobs claimed but left unfinished (dry-run, or beyond `max_items`). They are
    // released only AFTER the loop: during the loop every claimed row stays
    // `running`, so the loop keeps draining instead of re-claiming them.
    let mut to_release: Vec<i64> = Vec::new();
    // Set once a round has done work, cleared when the next empty round fires
    // the drain-edge stale sweep — so the sweep runs once per drain episode,
    // not on every idle poll.
    let mut pending_stale_sweep = false;
    // Hourly rate accumulator: `None` when metrics are disabled or this is a
    // dry run (a dry run must write nothing, even though it does exercise the
    // round/idle machinery). Declared outside the async block so the final
    // partial hour can be closed after the loop regardless of how it exited.
    let mut rollup = if config.metrics.is_some() && !config.dry_run {
        Some(HourlyRollup::new(Utc::now(), config))
    } else {
        None
    };

    // The claim loop runs inside an async block so that, whatever way it exits
    // (drained, `--max-items`, graceful shutdown, or a DB error via `?`), the
    // trailing release of unfinished rows always runs before we return.
    let loop_result: Result<(), DequeueError> = async {
        loop {
            // Graceful shutdown: stop claiming new rounds as soon as it is asked.
            if shutdown.is_triggered() {
                break;
            }

            // Close the hour if the clock crossed a boundary during the round
            // (or idle poll) that just finished — by now its idle time has been
            // folded into the rollup, so the closed row is complete.
            flush_hour(db, config, &mut rollup, &stats).await;

            let jobs = queue::claim_many(db, topic, config.claim_batch, config.lease).await?;
            if jobs.is_empty() {
                // Drain edge: the queue emptied after a productive round, so
                // everything this worker could process is done. Sweep this
                // registry's stale results before parking idle — and before
                // the idle heartbeat, so `nro-enqueue` never sees `idle` and
                // starts the next cycle against a not-yet-swept table.
                if pending_stale_sweep {
                    pending_stale_sweep = false;
                    sweep_drained_registry(db, config, shutdown, &mut stats).await;
                }
                // Report the empty round before parking, so an observer sees
                // `idle` during the poll sleep rather than a stale `running`.
                heartbeat(db, config, task_runs::TaskRunStatus::Idle).await;
                match config.idle_poll {
                    // Serve mode: idle one poll interval, but wake the instant
                    // shutdown is requested; the loop-top check then breaks out.
                    Some(poll) if !shutdown.is_triggered() => {
                        let parked = Instant::now();
                        tokio::select! {
                            _ = tokio::time::sleep(poll) => {}
                            _ = shutdown.wait() => {}
                        }
                        // Account the park so the closed hour's `busy_secs`
                        // excludes it; the loop-top flush then reads it.
                        if let Some(rollup) = rollup.as_mut() {
                            rollup.add_idle(parked.elapsed());
                        }
                        continue;
                    }
                    // One-shot mode, or shutdown already requested: drain is done.
                    _ => break,
                }
            }
            // A productive round: arm the drain-edge sweep (the next empty
            // round owes the sweep) and re-assert `running` (we may have been
            // `idle` on the previous round) so the worker never looks idle
            // while it still has work in hand.
            pending_stale_sweep = true;
            heartbeat(db, config, task_runs::TaskRunStatus::Running).await;

            for job in jobs {
                if config.max_items.is_some_and(|max| stats.processed >= max) {
                    to_release.push(job.id);
                    continue;
                }
                // Graceful shutdown mid-round: release every not-yet-started job so
                // none is left `running`; the loop-top check then breaks out.
                if shutdown.is_triggered() {
                    to_release.push(job.id);
                    continue;
                }

                match classify_line(&job.payload) {
                    ItemKind::Skip => {
                        stats.skipped += 1;
                        finalize_or_release(db, job.id, config.dry_run, &mut to_release).await?;
                    }
                    ItemKind::Asn => {
                        stats.discarded_asn += 1;
                        finalize_or_release(db, job.id, config.dry_run, &mut to_release).await?;
                    }
                    ItemKind::Ip { registry, addr } => {
                        stats.processed += 1;
                        if config.dry_run {
                            tracing::info!(%addr, "dry-run: would query RDAP");
                            to_release.push(job.id);
                            continue;
                        }
                        // The rate-limit wait is cancel-safe (a dropped future
                        // consumes no token): if shutdown lands while parked,
                        // release this job and stop rather than starting the query.
                        tokio::select! {
                            _ = limiter.wait_for(registry.as_ref()) => {}
                            _ = shutdown.wait() => {
                                to_release.push(job.id);
                                continue;
                            }
                        }
                        // The rate-limit wait + geofeed download can be slow; renew
                        // the lease so this row isn't re-claimed mid-processing.
                        queue::renew_lease(db, job.id, config.lease).await?;
                        // A productive round can run many minutes at the rate
                        // limit, so refresh the `running` heartbeat periodically
                        // — otherwise a long drain looks like a crash to an
                        // observer watching the idle gate.
                        if stats.processed % HEARTBEAT_EVERY == 0 {
                            heartbeat(db, config, task_runs::TaskRunStatus::Running).await;
                            // The same periodic hook also bounds how long an
                            // hour boundary can go unnoticed inside a long
                            // rate-limited round, keeping the closing-bucket
                            // attribution error to one heartbeat interval.
                            flush_hour(db, config, &mut rollup, &stats).await;
                        }
                        // Finish the current item: past the cancellable waits we let
                        // the (network-bounded) query + store run to completion,
                        // then the loop-top check breaks out.
                        // The delegated block this record describes, so an
                        // RDAP-query failure can be keyed to the whole
                        // network rather than just the queried start address.
                        let delegated = delegated_range(&job.payload);
                        match process_ip(
                            db,
                            addr,
                            registry,
                            delegated,
                            Some(job.id),
                            client,
                            store,
                            geofeed_client,
                            &limiter,
                            &mut stats,
                        )
                        .await
                        {
                            Ok(ItemOutcome::Stored) => queue::mark_done(db, job.id).await?,
                            Ok(ItemOutcome::NotFound { url }) => {
                                // A 404 is a permanent answer, so the job is
                                // finished rather than retried — but the URL is
                                // still worth logging, because "the RIR says
                                // this delegation has no RDAP object" is exactly
                                // the kind of thing an operator audits. The
                                // counter itself is tallied in `process_ip`,
                                // beside the classification that produced it.
                                tracing::warn!(
                                    %registry,
                                    %addr,
                                    %url,
                                    "rdap query returned 404: record absent, nothing stored"
                                );
                                queue::mark_done(db, job.id).await?;
                            }
                            Err(err) => {
                                // Attribute the failure to the stage that
                                // raised it; `failed` stays the total.
                                stats.count_failure(err.stage, err.permanent);
                                if err.permanent {
                                    // A permanent failure (a parse error, a
                                    // gone/forbidden status): retrying can
                                    // never change the outcome, so go
                                    // terminal now with `max_attempts = 0`
                                    // — `attempts >= 0` always holds, so
                                    // the row lands in `failed` with
                                    // `last_error` recorded, without
                                    // consuming the retry ladder. The
                                    // backoff is irrelevant on a terminal
                                    // row (`locked_until` is cleared).
                                    queue::mark_failed(
                                        db,
                                        job.id,
                                        0,
                                        config.retry_backoff,
                                        &err.to_string(),
                                    )
                                    .await?;
                                    tracing::error!(
                                        %registry,
                                        %addr,
                                        stage = %err.stage,
                                        url = %err.url_field(),
                                        error = %err.source,
                                        "item failed permanently: not retryable"
                                    );
                                    continue;
                                }
                                // `ItemFailure`'s Display leads with the URL, so
                                // `last_error` names the request too.
                                let outcome = queue::mark_failed(
                                    db,
                                    job.id,
                                    config.max_attempts,
                                    config.retry_backoff,
                                    &err.to_string(),
                                )
                                .await?;
                                match outcome {
                                    queue::JobOutcome::Requeued => {
                                        tracing::warn!(
                                            %registry,
                                            %addr,
                                            stage = %err.stage,
                                            url = %err.url_field(),
                                            error = %err.source,
                                            "item failed, will retry"
                                        );
                                    }
                                    queue::JobOutcome::Failed => {
                                        tracing::error!(
                                            %registry,
                                            %addr,
                                            stage = %err.stage,
                                            url = %err.url_field(),
                                            error = %err.source,
                                            "item failed permanently"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if config.max_items.is_some_and(|max| stats.processed >= max) {
                break;
            }
        }
        Ok(())
    }
    .await;

    // Release the unfinished rows in bounded chunks on EVERY exit path —
    // including a DB error that aborted the loop — so a graceful shutdown (or a
    // transient failure) never leaves claimed rows `running` until the lease
    // lapses. A release failure is itself recovered by the lease, so log it
    // rather than masking the original loop error.
    for chunk in to_release.chunks(RELEASE_CHUNK) {
        if let Err(err) = queue::release(db, chunk).await {
            tracing::error!(
                %err,
                ids = chunk.len(),
                "failed to release claimed jobs back to pending; the lease will recover them"
            );
        }
    }

    // Close the still-open hour before reporting the loop's outcome, so the
    // final partial hour is recorded whether the drain finished cleanly, hit
    // `--max-items`, or was ended by a shutdown or a DB error.
    flush_hour_final(db, config, &mut rollup, &stats).await;

    loop_result?;
    Ok(stats)
}

/// Max ids passed to a single [`queue::release`] call, to keep the
/// `id = ANY($1)` array bounded.
const RELEASE_CHUNK: usize = 1000;

/// How often (in processed IP records) to refresh the `running` heartbeat
/// inside a productive round, so a long rate-limited drain never looks stale.
const HEARTBEAT_EVERY: usize = 16;

/// Bump the configured `task_runs` heartbeat to `status`, if a run id is set.
///
/// A heartbeat failure is logged and swallowed: losing the dashboard signal must
/// never abort a drain that is otherwise making progress.
async fn heartbeat(db: &Db, config: &DequeueConfig, status: task_runs::TaskRunStatus) {
    let Some(run_id) = config.run_id else {
        return;
    };
    if let Err(err) = task_runs::heartbeat(db, run_id, status).await {
        tracing::warn!(%err, %status, "dequeue heartbeat failed; continuing");
    }
}

/// Saturating `now - mark` for one counter, widened to the `i64` the column
/// uses. Saturating because a snapshot taken out of order must never produce a
/// negative contribution to an additive row.
fn counter_delta(now: usize, mark: usize) -> i64 {
    now.saturating_sub(mark) as i64
}

/// The [`metrics::HourlyDelta`] for a window between two stats snapshots.
///
/// Pure so the arithmetic is testable without a clock or a database: the
/// caller supplies the window length and how much of it was parked idle, and
/// busy time is their difference (saturating, so a mis-attributed idle can
/// never make it negative).
fn hour_delta(
    mark: &DequeueStats,
    now: &DequeueStats,
    window: Duration,
    idle: Duration,
    requests_per_min: u32,
    burst: u32,
) -> metrics::HourlyDelta {
    metrics::HourlyDelta {
        processed: counter_delta(now.processed, mark.processed),
        saved: counter_delta(now.saved, mark.saved),
        not_found: counter_delta(now.not_found, mark.not_found),
        failed: counter_delta(now.failed, mark.failed),
        rdap_failed: counter_delta(now.rdap_failed, mark.rdap_failed),
        rdap_status_failed: counter_delta(now.rdap_status_failed, mark.rdap_status_failed),
        geofeed_failed: counter_delta(now.geofeed_failed, mark.geofeed_failed),
        store_failed: counter_delta(now.store_failed, mark.store_failed),
        geofeeds: counter_delta(now.geofeeds, mark.geofeeds),
        geofeeds_new: counter_delta(now.geofeeds_new, mark.geofeeds_new),
        geofeeds_changed: counter_delta(now.geofeeds_changed, mark.geofeeds_changed),
        geofeeds_cleared: counter_delta(now.geofeeds_cleared, mark.geofeeds_cleared),
        geofeeds_unchanged: counter_delta(now.geofeed_unchanged, mark.geofeed_unchanged),
        busy_secs: window.saturating_sub(idle).as_secs_f64(),
        idle_secs: idle.as_secs_f64(),
        requests_per_min: requests_per_min as i32,
        burst: burst as i32,
    }
}

/// An hour the rollup has closed, ready to persist.
struct ClosedHour {
    /// Hour-truncated start of the hour being closed.
    bucket: DateTime<Utc>,
    /// Everything that happened in it.
    delta: metrics::HourlyDelta,
}

/// Rolling per-hour accumulator for one dequeue worker.
///
/// The worker calls [`HourlyRollup::close_if_needed`] at the points it already
/// heartbeats. When the wall clock has moved into a new hour, the accumulated
/// window is handed back as a [`ClosedHour`] to persist and the window resets.
/// The closing-bucket attribution rule is documented in `README.md#hourly-rollup-attribution`.
struct HourlyRollup {
    /// Hour-truncated start of the bucket currently being accumulated.
    bucket: DateTime<Utc>,
    /// When the current window opened (at construction or the last flush).
    opened: Instant,
    /// Stats snapshot taken at the last flush; the delta is `stats - mark`.
    mark: DequeueStats,
    /// Time parked in the idle poll since the window opened.
    idle: Duration,
    /// The rate in force, stamped on each closed hour so a later config change
    /// stays visible in the history.
    requests_per_min: u32,
    /// Burst capacity in force (see [`Self::requests_per_min`]).
    burst: u32,
}

impl HourlyRollup {
    /// Open a rollup for the hour containing `now`, with nothing counted yet.
    fn new(now: DateTime<Utc>, config: &DequeueConfig) -> Self {
        Self {
            bucket: metrics::hour_bucket(now),
            opened: Instant::now(),
            mark: DequeueStats::default(),
            idle: Duration::ZERO,
            requests_per_min: config.requests_per_min,
            burst: config.burst,
        }
    }

    /// Account for `parked` seconds spent in the idle poll.
    fn add_idle(&mut self, parked: Duration) {
        self.idle += parked;
    }

    /// Snapshot the open bucket and reset the window onto the same bucket.
    ///
    /// Shared by the boundary and exit paths: the caller decides *when* the
    /// bucket is emitted, this decides what it contains.
    fn emit(&mut self, stats: &DequeueStats) -> ClosedHour {
        let delta = hour_delta(
            &self.mark,
            stats,
            self.opened.elapsed(),
            self.idle,
            self.requests_per_min,
            self.burst,
        );
        self.mark = *stats;
        self.opened = Instant::now();
        self.idle = Duration::ZERO;
        ClosedHour {
            bucket: self.bucket,
            delta,
        }
    }

    /// Close the open hour if `now` has moved **forward** past it, resetting
    /// the window onto the new hour.
    ///
    /// Returns `None` (and changes nothing) while the clock is still inside the
    /// open bucket, which is the case on most calls. A backward step across a
    /// boundary (an NTP correction, not the usual slew) also returns `None`:
    /// the rollup keeps accumulating in its original bucket until the clock
    /// comes back, rather than closing a bucket early and reopening one it has
    /// already written.
    fn close_if_needed(&mut self, now: DateTime<Utc>, stats: &DequeueStats) -> Option<ClosedHour> {
        let current = metrics::hour_bucket(now);
        if current <= self.bucket {
            return None;
        }
        let closed = self.emit(stats);
        self.bucket = current;
        Some(closed)
    }

    /// Close the open hour unconditionally, for the process-exit path.
    ///
    /// The clock has not moved on at exit, so [`close_if_needed`](Self::close_if_needed)
    /// would leave the final partial hour unwritten. This emits it anyway;
    /// because the upsert is additive, a later worker finishing the same hour
    /// still lands in the same row.
    fn force_close(&mut self, stats: &DequeueStats) -> ClosedHour {
        self.emit(stats)
    }
}

/// Close the rollup's hour if the clock crossed a boundary, and persist it.
///
/// A no-op when `rollup` is `None` (metrics disabled or a dry run), so call
/// sites stay unconditional.
async fn flush_hour(
    db: &Db,
    config: &DequeueConfig,
    rollup: &mut Option<HourlyRollup>,
    stats: &DequeueStats,
) {
    let Some(rollup) = rollup.as_mut() else {
        return;
    };
    if let Some(closed) = rollup.close_if_needed(Utc::now(), stats) {
        persist_closed_hour(db, config, closed).await;
    }
}

/// Force-close the open hour on the exit path and persist it, so the final
/// partial hour is recorded rather than lost with the process.
async fn flush_hour_final(
    db: &Db,
    config: &DequeueConfig,
    rollup: &mut Option<HourlyRollup>,
    stats: &DequeueStats,
) {
    let Some(rollup) = rollup.as_mut() else {
        return;
    };
    persist_closed_hour(db, config, rollup.force_close(stats)).await;
}

/// Write one closed hour and prune this registry's expired rows.
///
/// Never fails: like [`heartbeat`], a write error is logged and swallowed so
/// losing a measurement cannot abort a drain that is making progress. The
/// caller's window is already reset — replaying a delta whose outcome is
/// uncertain would risk double-counting an hour, and a lost hour is the
/// cheaper mistake.
async fn persist_closed_hour(db: &Db, config: &DequeueConfig, closed: ClosedHour) {
    if let Err(err) = metrics::record(db, closed.bucket, config.registry, &closed.delta).await {
        tracing::warn!(
            %err,
            registry = %config.registry,
            bucket = %closed.bucket.to_rfc3339(),
            "hourly dequeue metrics write failed; continuing"
        );
    }
    // `None` (or a zero window) means no retention was configured, so there is
    // nothing to prune — and pruning with a 0-second window would delete the
    // row just written.
    let Some(keep_days) = config.metrics.map(|m| m.keep_days).filter(|d| *d > 0) else {
        return;
    };
    let older_than = Duration::from_secs(keep_days.saturating_mul(86_400));
    match metrics::prune(db, config.registry, older_than).await {
        Ok(0) => {}
        Ok(removed) => {
            tracing::info!(
                registry = %config.registry,
                removed,
                keep_days,
                "pruned expired hourly dequeue metrics"
            );
        }
        // Logged, not fatal: the next hour-close retries, and unpruned rows are
        // a growth problem rather than a correctness one. Silent failure here
        // would let the table grow forever with no signal.
        Err(err) => {
            tracing::warn!(
                %err,
                registry = %config.registry,
                keep_days,
                "hourly dequeue metrics prune failed; rows retained until the next hour close"
            );
        }
    }
}

/// In a real run a non-IP row is marked done; in dry-run it is released so the
/// queue is left unchanged.
async fn finalize_or_release(
    db: &Db,
    id: i64,
    dry_run: bool,
    to_release: &mut Vec<i64>,
) -> Result<(), DequeueError> {
    if dry_run {
        to_release.push(id);
    } else {
        queue::mark_done(db, id).await?;
    }
    Ok(())
}

/// Run the drain-edge stale sweep for this worker's registry and fold the
/// report into `stats`.
///
/// Never fails: a sweep error is logged and counted as a skip, so a purge
/// problem can never break the drain or strand the idle gate. Suppressed
/// under `dry_run` — a dry-run round must not delete anything, even though
/// stale rows from *earlier* real runs may well be on hand — and once
/// `shutdown` is triggered (exit promptly; the next run's drain edge, or a
/// `geofeed-purge` run, will do the sweep).
async fn sweep_drained_registry(
    db: &Db,
    config: &DequeueConfig,
    shutdown: &Shutdown,
    stats: &mut DequeueStats,
) {
    let Some(sweep_config) = &config.stale_sweep else {
        return;
    };
    if config.dry_run || shutdown.is_triggered() {
        return;
    }
    let report = match stale::sweep_registries(db, &[config.registry], sweep_config).await {
        Ok(report) => report,
        Err(err) => {
            stats.stale_sweep_skips += 1;
            tracing::warn!(
                registry = %config.registry,
                %err,
                "drain-edge stale sweep failed; continuing"
            );
            return;
        }
    };
    for sweep in &report.sweeps {
        match sweep.outcome {
            stale::SweepOutcome::Executed {
                results_deleted,
                entries_cascaded,
                geofeed_errors_deleted,
                rdap_errors_deleted,
            } => {
                stats.stale_results_deleted += results_deleted;
                stats.stale_entries_cascaded += entries_cascaded;
                stats.stale_geofeed_errors_deleted += geofeed_errors_deleted;
                stats.stale_rdap_errors_deleted += rdap_errors_deleted;
                // Only worth an info line when rows actually went; the
                // nothing-was-stale no-op is the common case and would be
                // pure noise at this point in every drain.
                if results_deleted > 0
                    || entries_cascaded > 0
                    || geofeed_errors_deleted > 0
                    || rdap_errors_deleted > 0
                {
                    tracing::info!(
                        registry = %config.registry,
                        results_deleted,
                        entries_cascaded,
                        geofeed_errors_deleted,
                        rdap_errors_deleted,
                        "drain-edge stale sweep deleted rows"
                    );
                }
            }
            stale::SweepOutcome::Skipped(reason) => {
                stats.stale_sweep_skips += 1;
                tracing::info!(
                    registry = %config.registry,
                    reason = reason.as_str(),
                    "drain-edge stale sweep stood down"
                );
            }
        }
    }
}

/// What an RDAP HTTP status code means for the queued item.
///
/// `icann-rdap-client` deliberately does not turn a non-2xx response into an
/// error — its wrapped request leaves `error_for_status` unused — so a 404 or a
/// 503 arrives as an ordinary `Ok` response. The dequeue pipeline classifies
/// the status itself rather than storing every answer as if it were good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusOutcome {
    /// 2xx — the response is good and should be stored.
    Found,
    /// 404 — the object does not exist. Permanent: finish the job, store
    /// nothing, consume no retry.
    NotFound,
    /// A permanent refusal (401, 403, 405, 406, 410) — the server will give
    /// the same answer to every retry, so the job goes terminal rather than
    /// burning the retry ladder.
    Rejected,
    /// Anything else (3xx, 400, 421, 429, 5xx, …) — assume the server may
    /// answer correctly later, so the item should be retried rather than
    /// stored.
    Retryable,
}

/// Map an RDAP HTTP status code onto its [`StatusOutcome`].
fn classify_status(status: u16) -> StatusOutcome {
    match status {
        200..=299 => StatusOutcome::Found,
        404 => StatusOutcome::NotFound,
        401 | 403 | 405 | 406 | 410 => StatusOutcome::Rejected,
        _ => StatusOutcome::Retryable,
    }
}

/// Whether a geofeed HTTP status makes the feed permanently unreachable.
///
/// The same permanent set the RDAP query applies: a 404 (the advertised
/// file is gone) or a permanent refusal (401, 403, 405, 406, 410 — the
/// host will answer every retry the same way). Every other non-2xx (a 5xx
/// outage, a redirect loop, a rate-limit refusal) may clear, so it stays
/// retryable. Delegates to [`classify_status`] so the permanent set has one
/// source of truth across both fetch paths.
fn geofeed_status_permanent(status: u16) -> bool {
    matches!(
        classify_status(status),
        StatusOutcome::NotFound | StatusOutcome::Rejected
    )
}

/// Recover the RDAP request URL a client error was raised against.
///
/// Only some [`RdapClientError`] variants carry it: transport failures keep the
/// URL on the inner `reqwest::Error`, and a body that failed to parse keeps it
/// on the parsing info's HTTP data. Two families report no URL, and for
/// different reasons:
///
/// - Bootstrap-stage failures (`BootstrapUnavailable`, an IANA fetch error, a
///   poisoned lock) happen before any RDAP request exists.
/// - `Response` — the body parsed as JSON but is not a valid RDAP document —
///   is raised after the request, but `RdapResponseError` carries no HTTP data
///   to recover the URL from.
fn url_from_client_error(err: &RdapClientError) -> Option<String> {
    match err {
        RdapClientError::Client(e) => e.url().map(|url| url.to_string()),
        RdapClientError::ParsingError(info) => info.http_data.request_uri.clone(),
        _ => None,
    }
}

/// Classify an RDAP client error into the persisted [`RdapErrorKind`] and a
/// stable snake_case `code` sub-classification. The split is by *where* the
/// failure happened, not by which enum variant it is (see the arm comments:
/// a body that came back but is not valid RDAP is `Parse`, not `Transport`).
///
/// `code` sub-classifies the parse problem so triage can tell a missing or
/// unknown `objectClassName` (`unknown_response`) from a raw serde error
/// (`serde`) or a bad address field (`addr_parse`). The set is documented in
/// the `rdap_errors` migration header and [`NewRdapError::code`].
fn classify_client_error(err: &RdapClientError) -> (RdapErrorKind, &'static str) {
    match err {
        // Body came back but could not be understood as RDAP → Parse.
        RdapClientError::ParsingError(_) => (RdapErrorKind::Parse, "parse"),
        RdapClientError::Json(_) => (RdapErrorKind::Parse, "serde"),
        RdapClientError::Response(resp) => match resp {
            RdapResponseError::UnknownRdapResponse => (RdapErrorKind::Parse, "unknown_response"),
            RdapResponseError::WrongJsonType(_) => (RdapErrorKind::Parse, "wrong_json_type"),
            RdapResponseError::SerdeJson(_) => (RdapErrorKind::Parse, "serde"),
            RdapResponseError::AddrParse(_) => (RdapErrorKind::Parse, "addr_parse"),
            RdapResponseError::CidrParse(_) => (RdapErrorKind::Parse, "cidr_parse"),
            RdapResponseError::InvalidNetworkType => (RdapErrorKind::Parse, "invalid_network_type"),
        },
        // Bootstrap-stage failure: no server to ask.
        RdapClientError::BootstrapUnavailable => (RdapErrorKind::Transport, "bootstrap"),
        // Everything else is a request that could not be completed (or a
        // pre-request client fault with no better bucket): transport.
        _ => (RdapErrorKind::Transport, "transport"),
    }
}

/// A per-item failure that carries the RDAP query URL when one is known, so
/// both the worker's log line and the `queue_jobs.last_error` column name the
/// exact request that failed and can be replayed by hand.
#[derive(Debug)]
pub struct ItemFailure {
    /// Which pipeline stage raised this, so the stats can attribute the failure
    /// and the log line can say where the pipeline stopped.
    pub stage: FailureStage,
    /// The RDAP query URL, if the failure has one.
    pub url: Option<String>,
    /// Whether retrying is pointless — the failure is permanent (a parse
    /// error, a gone/forbidden status), so the job goes terminal instead of
    /// consuming the retry ladder.
    pub permanent: bool,
    /// What went wrong.
    source: Box<dyn std::error::Error + Send + Sync>,
}

/// A message that stands in for an upstream `Display` too generic to be worth
/// persisting, while keeping the original error reachable in the source chain.
#[derive(Debug)]
struct DetailedFailure {
    message: String,
    source: RdapClientError,
}

impl std::fmt::Display for DetailedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DetailedFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl ItemFailure {
    /// Wrap a retryable error raised at `stage`, with the query URL already
    /// known (a transient non-2xx status, a geofeed download, a
    /// result-store write).
    fn at<E>(stage: FailureStage, url: impl Into<String>, err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self {
            stage,
            url: Some(url.into()),
            permanent: false,
            source: err.into(),
        }
    }

    /// Wrap a **permanent** error raised at `stage`: retrying cannot change
    /// the outcome, so the caller finishes the job immediately.
    fn permanent_at<E>(stage: FailureStage, url: impl Into<String>, err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self {
            stage,
            url: Some(url.into()),
            permanent: true,
            source: err.into(),
        }
    }

    /// Wrap an RDAP client error, recovering the request URL from whichever
    /// variant (if any) carries it. Always a [`FailureStage::Rdap`] failure:
    /// this is the only constructor used at the query call itself.
    ///
    /// A failure whose body came back but could not be understood as RDAP
    /// (a `Parse` classification) is permanent — the server's bytes will not
    /// change between retries. Transport and bootstrap failures stay
    /// retryable.
    fn from_client_error(err: RdapClientError) -> Self {
        // `ParsingError`'s `Display` is the fixed string "Error parsing
        // response" and it does not expose the boxed info as a source, so the
        // serde message that actually explains the failure would never reach
        // `last_error`. Substitute a message built from the inner error for
        // that one variant; every other variant renders usefully by itself.
        let url = url_from_client_error(&err);
        let permanent = matches!(classify_client_error(&err).0, RdapErrorKind::Parse);
        let message = match &err {
            RdapClientError::ParsingError(info) => {
                Some(format!("rdap response parse failed: {}", info.error))
            }
            _ => None,
        };
        let source: Box<dyn std::error::Error + Send + Sync> = match message {
            Some(message) => Box::new(DetailedFailure {
                message,
                source: err,
            }),
            None => Box::new(err),
        };
        Self {
            stage: FailureStage::Rdap,
            url,
            permanent,
            source,
        }
    }

    /// The URL as a structured log field value, naming the absence explicitly
    /// so a log query never has to distinguish a missing field from a null one.
    fn url_field(&self) -> &str {
        self.url.as_deref().unwrap_or("unknown")
    }
}

impl std::fmt::Display for ItemFailure {
    /// The URL leads when there is one, because this string is what
    /// [`queue::mark_failed`] persists into `last_error` — the record an
    /// operator reads when triaging a dead job.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.url {
            Some(url) => write!(f, "{url}: {}", self.source),
            None => write!(f, "{} (no request url recorded)", self.source),
        }
    }
}

impl std::error::Error for ItemFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.source as &(dyn std::error::Error + 'static))
    }
}

/// What [`process_ip`] did with one IP record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemOutcome {
    /// The RDAP response (and any geofeed) was stored.
    Stored,
    /// RDAP answered 404: the record is permanently absent, so nothing was
    /// stored and the job needs no retry.
    NotFound {
        /// The RDAP query URL that returned 404.
        url: String,
    },
}

/// Query RDAP for one IP record, store the response, and fetch any geofeed.
///
/// The queue-agnostic per-item core: `nro-dequeue` calls it with the claimed
/// job's id, and one-shot callers (e.g. `geofeed-query`) pass `None` so the
/// stored rows carry no queue provenance. Every store and error-recording path
/// already keys the job id as optional.
///
/// The RDAP query URL is recovered as soon as the client can name it and is
/// carried on every failure out of this function, so the caller can log and
/// persist it. A 404 is reported as [`ItemOutcome::NotFound`] rather than an
/// error: the object is permanently absent, so retrying would never help.
#[allow(clippy::too_many_arguments)]
pub async fn process_ip(
    db: &Db,
    addr: IpAddr,
    registry: Registry,
    delegated: Option<(IpAddr, IpAddr)>,
    job_id: Option<i64>,
    client: &RdapClient,
    store: &MemoryBootstrapStore,
    geofeed_client: &reqwest::Client,
    limiter: &HostRateLimiter,
    stats: &mut DequeueStats,
) -> Result<ItemOutcome, ItemFailure> {
    let query = match addr {
        IpAddr::V4(v4) => QueryType::IpV4Addr(v4),
        IpAddr::V6(v6) => QueryType::IpV6Addr(v6),
    };

    let response = match rdap_bootstrapped_request(&query, client, store, |_| {}).await {
        Ok(response) => response,
        Err(err) => {
            // Classify the client error by where it happened: a body that
            // came back but is not a valid RDAP document (a missing or
            // unknown `objectClassName`, a bad field) is a `Parse` failure,
            // not a transport one. Record the RDAP-query failure before
            // returning, keyed to the delegated block.
            let (kind, code) = classify_client_error(&err);
            record_rdap_failure(
                stats,
                db,
                addr,
                registry,
                job_id,
                delegated,
                kind,
                code,
                &err.to_string(),
            )
            .await;
            return Err(ItemFailure::from_client_error(err));
        }
    };
    stats.queried += 1;

    // Fall back to an address-keyed pseudo-URL if the client did not record the
    // request URI, so the stored row stays attributable to the address.
    let url = response
        .http_data
        .request_uri
        .clone()
        .unwrap_or_else(|| format!("unknown/{addr}"));

    // The client reports any status as a plain success, so decide here what
    // this one means before touching the geofeed or the store.
    match classify_status(response.http_data.status_code) {
        StatusOutcome::Found => {
            // The RDAP query worked: clear any RDAP-query error an earlier
            // run left under this address (latest-verdict-wins). Done here,
            // right after the query is confirmed good, so the clear happens
            // regardless of what the geofeed does next — a later geofeed
            // failure must not leave a stale "RDAP is broken" verdict
            // behind. Best-effort on its own transaction.
            clear_rdap_errors(stats, db, addr, registry, job_id, delegated).await;
        }
        StatusOutcome::NotFound => {
            stats.not_found += 1;
            let detail = format!("rdap http status {}", response.http_data.status_code);
            record_rdap_failure(
                stats,
                db,
                addr,
                registry,
                job_id,
                delegated,
                RdapErrorKind::Status,
                "not_found",
                &detail,
            )
            .await;
            return Ok(ItemOutcome::NotFound { url });
        }
        StatusOutcome::Rejected => {
            // A permanent refusal (401/403/405/406/410): the server will
            // answer every retry the same way, so fail the job now rather
            // than burning the retry ladder.
            let detail = format!("rdap http status {}", response.http_data.status_code);
            record_rdap_failure(
                stats,
                db,
                addr,
                registry,
                job_id,
                delegated,
                RdapErrorKind::Status,
                "rejected",
                &detail,
            )
            .await;
            return Err(ItemFailure::permanent_at(
                FailureStage::RdapStatus,
                url,
                detail,
            ));
        }
        StatusOutcome::Retryable => {
            let detail = format!("rdap http status {}", response.http_data.status_code);
            record_rdap_failure(
                stats,
                db,
                addr,
                registry,
                job_id,
                delegated,
                RdapErrorKind::Status,
                "http_status",
                &detail,
            )
            .await;
            return Err(ItemFailure::at(FailureStage::RdapStatus, url, detail));
        }
    }

    let json = serde_json::to_string(&response.rdap)
        .map_err(|err| ItemFailure::at(FailureStage::Store, &url, err))?;

    let href = geofeed_href(&response.rdap);
    // The IP network of this RDAP query (its start–end range), used to classify
    // each geofeed line. `None` (non-network / undeterminable) makes every line
    // `NotApplicable`.
    let qnet = query_network(&response.rdap);
    let mut csv: Option<Vec<u8>> = None;
    let mut entries: Vec<geofeed::NewGeofeedEntry> = Vec::new();
    let mut signature: Option<results::NewGeofeedSignature> = None;
    // Problems found with this item's geofeed, to persist alongside the
    // result. Empty means "no problems" — the replace in the store
    // transaction then clears any errors an earlier run left behind.
    let mut errors: Vec<NewGeofeedError> = Vec::new();
    // Set when the advertised feed is rejected as invalid (no parseable
    // entries, or non-UTF-8 bytes). The RDAP result is still stored; the
    // rejection is raised as a permanent failure after the store succeeds.
    let mut feed_rejected: Option<String> = None;
    if let Some(href) = href.as_deref() {
        limiter.wait_for(host_of(href)).await;
        let resp = match geofeed_client.get(href).send().await {
            Ok(resp) => resp,
            Err(err) => {
                record_fetch_failure(
                    stats,
                    db,
                    addr,
                    registry,
                    job_id,
                    qnet,
                    href,
                    "transport",
                    &err.to_string(),
                )
                .await;
                return Err(ItemFailure::at(FailureStage::Geofeed, &url, err));
            }
        };
        // A non-success status means we could not fetch the feed at all.
        // The permanent set (404, 401/403/405/406/410) fails the job
        // without consuming the ladder; any other non-2xx (a 5xx outage,
        // a redirect loop, …) may clear, so it stays a transient fetch
        // failure the job retries.
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let permanent = geofeed_status_permanent(status);
            // Same code vocabulary the RDAP status path uses: a gone feed is
            // `not_found`, a permanent refusal is `rejected`, anything
            // else is a transient `http_status`.
            let code = match classify_status(status) {
                StatusOutcome::NotFound => "not_found",
                StatusOutcome::Rejected => "rejected",
                _ => "http_status",
            };
            let detail = format!("geofeed {href}: HTTP {status}");
            record_fetch_failure(stats, db, addr, registry, job_id, qnet, href, code, &detail)
                .await;
            let failure = if permanent {
                ItemFailure::permanent_at(FailureStage::Geofeed, url, detail)
            } else {
                ItemFailure::at(FailureStage::Geofeed, url, detail)
            };
            return Err(failure);
        }
        let bytes = match resp.bytes().await {
            Ok(bytes) => bytes,
            Err(err) => {
                record_fetch_failure(
                    stats,
                    db,
                    addr,
                    registry,
                    job_id,
                    qnet,
                    href,
                    "transport",
                    &err.to_string(),
                )
                .await;
                return Err(ItemFailure::at(FailureStage::Geofeed, &url, err));
            }
        };
        // Validate the download against RFC 8805 before storing it. Field-level
        // failures are logged regardless of the file-level outcome; a file with
        // no valid entries (or non-UTF-8 bytes) is rejected and its CSV is
        // dropped — but the advertised `href` is kept, the RDAP result is
        // still stored, and the rejection is carried out as a permanent
        // failure after the store (an invalid feed is a permanent condition,
        // not transient).
        match validate_geofeed(&bytes) {
            Ok(mut report) => {
                log_geofeed_failures(href, addr, &report);
                log_geofeed_recoveries(href, addr, &report);
                // Project the per-line problems (dropped lines as errors,
                // repairs as warnings) into persisted rows before
                // `report.entries` is consumed below.
                errors.extend(report_problems(href, &report));
                if report.is_geofeed() {
                    stats.geofeeds += 1;
                    stats.geofeed_lines_recovered += report.recovered_entries;
                    csv = Some(bytes.to_vec());
                    // Take the file-level signature before consuming
                    // `report.entries` (which moves out of `report`). Its range
                    // classifies each line's `sig_claim`; the blob is stored on
                    // the result row.
                    let sig = report.signature.take();
                    let sig_range = sig.as_ref().map(|s| (s.start, s.end));
                    if let Some(s) = sig {
                        tally_signed_feed(stats, sig_range, qnet);
                        signature = Some(results::NewGeofeedSignature {
                            start: s.start,
                            end: s.end,
                            base64: s.base64,
                        });
                    }
                    // Project each valid line into a queryable row; empty geo
                    // fields are stored as NULL. Each line's prefix is classified
                    // against this query's network (`claim`) and against the
                    // feed's signature range (`sig_claim`), each tallied by class.
                    for e in report.entries {
                        // A range-repaired line owns the first CIDR block;
                        // the rest are synthesised as sibling rows sharing
                        // its fields and line number. The geo fields are
                        // normalised once and cloned per row.
                        let alpha2code = non_empty(e.alpha2code);
                        let region = non_empty(e.region);
                        let city = non_empty(e.city);
                        let postal_code = non_empty(e.postal_code);
                        let prefixes =
                            std::iter::once(e.prefix).chain(e.extra_prefixes.iter().copied());
                        for prefix in prefixes {
                            let claim = geofeed::classify_prefix(prefix, qnet);
                            tally_claim(stats, claim, false);
                            let sig_claim = geofeed::classify_prefix(prefix, sig_range);
                            tally_claim(stats, sig_claim, true);
                            entries.push(geofeed::NewGeofeedEntry {
                                prefix,
                                claim,
                                sig_claim,
                                alpha2code: alpha2code.clone(),
                                region: region.clone(),
                                city: city.clone(),
                                postal_code: postal_code.clone(),
                                line_number: e.line as i64,
                                repaired: e.repaired,
                            });
                        }
                        stats.geofeed_entries_synthesized += e.extra_prefixes.len();
                    }
                } else {
                    tracing::warn!(
                        %href, %addr,
                        "downloaded geofeed has no valid RFC 8805 entries, not stored"
                    );
                    stats.geofeeds_invalid += 1;
                    feed_rejected =
                        Some("downloaded geofeed has no valid RFC 8805 entries".to_string());
                    errors.push(NewGeofeedError {
                        href: href.to_string(),
                        kind: GeofeedErrorKind::Parse,
                        severity: GeofeedErrorSeverity::Error,
                        code: "no_valid_entries".to_string(),
                        line_number: None,
                        field: None,
                        value: None,
                        detail: "downloaded geofeed has no valid RFC 8805 entries".to_string(),
                    });
                }
            }
            Err(err) => {
                tracing::warn!(%href, %addr, reason = %err, "downloaded geofeed is not RFC 8805, not stored");
                stats.geofeeds_invalid += 1;
                feed_rejected = Some(format!("downloaded geofeed is not RFC 8805: {err}"));
                errors.push(NewGeofeedError {
                    href: href.to_string(),
                    kind: GeofeedErrorKind::Parse,
                    severity: GeofeedErrorSeverity::Error,
                    code: "not_utf8".to_string(),
                    line_number: None,
                    field: None,
                    value: None,
                    detail: err.to_string(),
                });
            }
        }
    }

    // Store the result and refresh its geofeed entries and error records
    // atomically. The entry and error replaces run even when their sets are
    // empty, so a feed that is absent or has become clean clears any rows
    // left by an earlier run. The result row is written first because
    // `geofeed_entries` has a foreign key to it.
    //
    // The whole store is one fallible unit so any of its failures can be
    // reported with the query URL that produced the data being stored.
    let (outcome, error_rows) = async {
        let mut tx = db.pool().begin().await?;
        results::upsert_rdap_result_tx(
            &mut tx,
            addr,
            registry,
            job_id,
            Some(&url),
            &json,
            href.as_deref(),
            csv.as_deref(),
            signature.as_ref(),
            qnet,
        )
        .await?;
        let outcome = geofeed::replace_entries(&mut tx, addr, &entries).await?;
        let error_rows =
            geofeed_errors::replace_errors_tx(&mut tx, addr, registry, job_id, qnet, &errors)
                .await?;
        tx.commit().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((outcome, error_rows))
    }
    .await
    .map_err(|err| ItemFailure::at(FailureStage::Store, &url, err))?;
    stats.saved += 1;
    match outcome {
        geofeed::ReplaceOutcome::Replaced { rows, change } => {
            stats.geofeed_rows += usize::try_from(rows).unwrap_or(usize::MAX);
            match change {
                geofeed::EntryChangeKind::New => stats.geofeeds_new += 1,
                geofeed::EntryChangeKind::Changed => stats.geofeeds_changed += 1,
                geofeed::EntryChangeKind::Cleared => stats.geofeeds_cleared += 1,
                geofeed::EntryChangeKind::FirstEmpty => {}
            }
        }
        geofeed::ReplaceOutcome::Unchanged => {
            tracing::debug!(%url, %addr, "geofeed entries unchanged, rewrite skipped");
            stats.geofeed_unchanged += 1;
        }
    }
    stats.geofeed_error_rows += usize::try_from(error_rows).unwrap_or(usize::MAX);
    tracing::debug!(%url, %addr, "rdap result stored");
    // A feed rejected as invalid (no parseable lines, or non-UTF-8 bytes)
    // is a permanent condition: the RDAP result is stored above, but the
    // job fails without consuming the retry ladder.
    if let Some(detail) = feed_rejected {
        return Err(ItemFailure::permanent_at(
            FailureStage::Geofeed,
            url,
            detail,
        ));
    }
    Ok(ItemOutcome::Stored)
}

/// Map an empty geofeed field to `NULL` so absent values aren't stored as `""`.
fn non_empty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

/// Tally a geofeed line's [`GeofeedClaim`] into the matching [`DequeueStats`]
/// counter. `sig` selects the signature-range counters (`sig_*`) over the
/// query-network counters (`geofeed_*`).
fn tally_claim(stats: &mut DequeueStats, claim: geofeed::GeofeedClaim, sig: bool) {
    use geofeed::GeofeedClaim::*;
    match (claim, sig) {
        (Contained, false) => stats.geofeed_contained += 1,
        (PartiallyOverclaimed, false) => stats.geofeed_partially_overclaimed += 1,
        (Overclaimed, false) => stats.geofeed_overclaimed += 1,
        (NotApplicable, false) => stats.geofeed_not_applicable += 1,
        (Contained, true) => stats.sig_contained += 1,
        (PartiallyOverclaimed, true) => stats.sig_partially_overclaimed += 1,
        (Overclaimed, true) => stats.sig_overclaimed += 1,
        (NotApplicable, true) => stats.sig_not_applicable += 1,
    }
}

/// Record one signed feed: bump the signed total and tally its per-signature
/// claim (signature range vs. query network) in the same step — the single
/// place the sum invariant lives (see `README.md#signed-feed-sum-invariant`).
fn tally_signed_feed(
    stats: &mut DequeueStats,
    sig_range: Option<(IpAddr, IpAddr)>,
    query_network: Option<(IpAddr, IpAddr)>,
) {
    stats.geofeeds_signed += 1;
    tally_sig_query_claim(stats, geofeed::classify_range(sig_range, query_network));
}

/// Tally a signed feed's per-signature [`GeofeedClaim`] (signature range vs.
/// query network) into the matching [`DequeueStats`] counter — the third axis,
/// complementing [`tally_claim`]'s two per-line ones.
fn tally_sig_query_claim(stats: &mut DequeueStats, claim: geofeed::GeofeedClaim) {
    use geofeed::GeofeedClaim::*;
    match claim {
        Contained => stats.sig_query_contained += 1,
        PartiallyOverclaimed => stats.sig_query_partially_overclaimed += 1,
        Overclaimed => stats.sig_query_overclaimed += 1,
        NotApplicable => stats.sig_query_not_applicable += 1,
    }
}

/// Log each RFC 8805 field-level failure (field name + offending value) as a
/// warning. The report's failure list is already bounded by the validator, so
/// every retained failure is logged; if the validator truncated, a trailing
/// summary records that more were dropped.
fn log_geofeed_failures(href: &str, addr: IpAddr, report: &GeofeedReport) {
    for failure in &report.failures {
        tracing::warn!(
            %href,
            %addr,
            line = failure.line,
            field = failure.field,
            value = %failure.value,
            "geofeed field failed RFC 8805 validation"
        );
    }
    if report.failures_truncated {
        tracing::warn!(
            %href,
            %addr,
            logged = report.failures.len(),
            "additional geofeed field failures suppressed"
        );
    }
}

/// Log each recoverable-error repair as a warning: the line was accepted, but
/// only because the validator repaired a typo the publisher should know
/// about. Like the failure log, the report's recovery list is already bounded
/// by the validator, and a trailing summary records any suppression.
fn log_geofeed_recoveries(href: &str, addr: IpAddr, report: &GeofeedReport) {
    for recovery in &report.recoveries {
        tracing::warn!(
            %href,
            %addr,
            line = recovery.line,
            kind = %recovery.kind,
            from = %recovery.from,
            to = %recovery.to,
            "geofeed line repaired and accepted"
        );
    }
    if report.recoveries_truncated {
        tracing::warn!(
            %href,
            %addr,
            logged = report.recoveries.len(),
            "additional geofeed line repairs suppressed"
        );
    }
}

/// Project a validation report's per-line problems into persisted
/// [`NewGeofeedError`] rows: dropped lines as `field_invalid` errors,
/// repairs as warnings keyed by the [`RecoveryKind`](crate::geofeed::RecoveryKind)
/// token, and the validator's truncation flags as summary rows.
///
/// The report's lists are already bounded by the validator, so the row count
/// this produces is bounded too — the same cap that limits the log limits the
/// table.
fn report_problems(href: &str, report: &GeofeedReport) -> Vec<NewGeofeedError> {
    let mut problems = Vec::new();
    for failure in &report.failures {
        problems.push(NewGeofeedError {
            href: href.to_string(),
            kind: GeofeedErrorKind::Parse,
            severity: GeofeedErrorSeverity::Error,
            code: "field_invalid".to_string(),
            line_number: Some(failure.line as i64),
            field: Some(failure.field.to_string()),
            value: Some(failure.value.clone()),
            detail: format!(
                "line {}: field {} failed RFC 8805 validation",
                failure.line, failure.field
            ),
        });
    }
    if report.failures_truncated {
        problems.push(NewGeofeedError {
            href: href.to_string(),
            kind: GeofeedErrorKind::Parse,
            severity: GeofeedErrorSeverity::Error,
            code: "failures_truncated".to_string(),
            line_number: None,
            field: None,
            value: None,
            detail: format!(
                "additional geofeed field failures suppressed ({} logged)",
                report.failures.len()
            ),
        });
    }
    for recovery in &report.recoveries {
        problems.push(NewGeofeedError {
            href: href.to_string(),
            kind: GeofeedErrorKind::Parse,
            severity: GeofeedErrorSeverity::Warning,
            code: recovery.kind.to_string(),
            line_number: Some(recovery.line as i64),
            field: None,
            value: Some(recovery.from.clone()),
            detail: format!(
                "line {} repaired: {} -> {}",
                recovery.line, recovery.from, recovery.to
            ),
        });
    }
    if report.recoveries_truncated {
        problems.push(NewGeofeedError {
            href: href.to_string(),
            kind: GeofeedErrorKind::Parse,
            severity: GeofeedErrorSeverity::Warning,
            code: "recoveries_truncated".to_string(),
            line_number: None,
            field: None,
            value: None,
            detail: format!(
                "additional geofeed line repairs suppressed ({} logged)",
                report.recoveries.len()
            ),
        });
    }
    problems
}

/// Best-effort record of a geofeed fetch failure.
///
/// The fetch-failure path never reaches the result-store transaction (the
/// item fails whole, by design), so the error is written on its own
/// transaction here. Recording must never change the job's failure
/// semantics: a failed error write is logged and swallowed, and the caller
/// still returns the original fetch failure.
///
/// The replace-per-address semantics mean each failed attempt overwrites the
/// address's error set, so the table always shows the latest verdict.
#[allow(clippy::too_many_arguments)]
async fn record_fetch_failure(
    stats: &mut DequeueStats,
    db: &Db,
    addr: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    qnet: Option<(IpAddr, IpAddr)>,
    href: &str,
    code: &str,
    detail: &str,
) {
    let errors = [NewGeofeedError {
        href: href.to_string(),
        kind: GeofeedErrorKind::Fetch,
        severity: GeofeedErrorSeverity::Error,
        code: code.to_string(),
        line_number: None,
        field: None,
        value: None,
        detail: detail.to_string(),
    }];
    match geofeed_errors::replace_errors(db, addr, registry, job_id, qnet, &errors).await {
        Ok(n) => stats.geofeed_error_rows += usize::try_from(n).unwrap_or(usize::MAX),
        Err(err) => {
            tracing::warn!(%addr, %href, %err, "failed to record geofeed fetch error");
        }
    }
}

/// Best-effort record of an RDAP-query failure.
///
/// Mirrors [`record_fetch_failure`]: the RDAP-query failure paths never
/// reach the result-store transaction (the item fails whole, by design),
/// so the error is written on its own transaction here. Recording must
/// never change the job's failure semantics: a failed error write is
/// logged and swallowed, and the caller still returns the original
/// failure.
///
/// The error is keyed by the delegated network range (`delegated`), so a
/// public lookup by any IP in that block finds it — the RDAP query itself
/// only touched the start address, but the failure is a property of the
/// whole delegated block's RDAP.
#[allow(clippy::too_many_arguments)]
async fn record_rdap_failure(
    stats: &mut DequeueStats,
    db: &Db,
    addr: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    delegated: Option<(IpAddr, IpAddr)>,
    kind: RdapErrorKind,
    code: &str,
    detail: &str,
) {
    let errors = [NewRdapError {
        kind,
        severity: RdapErrorSeverity::Error,
        code: code.to_string(),
        detail: detail.to_string(),
    }];
    match rdap_errors::replace_errors(db, addr, registry, job_id, delegated, &errors).await {
        Ok(n) => stats.rdap_error_rows += usize::try_from(n).unwrap_or(usize::MAX),
        Err(err) => {
            tracing::warn!(%addr, %err, "failed to record rdap query error");
        }
    }
}

/// Best-effort clear of an address's RDAP-query errors after a successful
/// query (latest-verdict-wins).
///
/// Runs on its own transaction so it happens as soon as the RDAP query is
/// confirmed good, independent of the geofeed outcome. Recording must never
/// change the job's semantics: a failed clear is logged and swallowed.
///
/// The clear deletes by `addr` (the replace's `DELETE` half), so `delegated`
/// is carried only for call-site symmetry with the failure path — with an
/// empty error set `replace_errors` returns after the delete and never
/// reads the range.
async fn clear_rdap_errors(
    stats: &mut DequeueStats,
    db: &Db,
    addr: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    delegated: Option<(IpAddr, IpAddr)>,
) {
    match rdap_errors::replace_errors(db, addr, registry, job_id, delegated, &[]).await {
        Ok(n) => stats.rdap_error_rows += usize::try_from(n).unwrap_or(usize::MAX),
        Err(err) => {
            tracing::warn!(%addr, %err, "failed to clear rdap query errors");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use governor::clock::FakeRelativeClock;
    use governor::middleware::NoOpMiddleware;
    use governor::nanos::Nanos;
    use governor::state::keyed::DashMapStateStore;
    use icann_rdap_client::ParsingErrorInfo;
    use icann_rdap_common::httpdata::HttpData;
    use std::time::Instant;

    #[test]
    fn classify_resolves_ip_records() {
        // GIVEN an ipv4 and an ipv6 delegation record
        let v4 = "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|A91872ED|e-stats";
        let v6 = "ripencc|DE|ipv6|2001:db8::|32|20100101|assigned|abc|e-stats";
        // WHEN classified
        // THEN each yields an Ip item with the registry and start address
        assert_eq!(
            classify_line(v4),
            ItemKind::Ip {
                registry: Registry::Apnic,
                addr: IpAddr::V4(Ipv4Addr::new(1, 0, 0, 0)),
            }
        );
        assert_eq!(
            classify_line(v6),
            ItemKind::Ip {
                registry: Registry::Ripencc,
                addr: IpAddr::V6("2001:db8::".parse().unwrap()),
            }
        );
    }

    #[test]
    fn classify_discards_asn_and_autnum() {
        // GIVEN AS-number records under both spellings
        // WHEN classified
        // THEN both are discarded (never queried)
        assert_eq!(
            classify_line("arin|US|asn|1|1|20010920|assigned|e5|e-stats"),
            ItemKind::Asn
        );
        assert_eq!(
            classify_line("ripencc|EU|autnum|7|1|19930901|assigned|x|e-stats"),
            ItemKind::Asn
        );
    }

    #[test]
    fn classify_skips_non_ip_and_malformed() {
        // GIVEN serial / summary / iana / short / bad-address lines
        // WHEN classified
        // THEN all are Skip
        assert_eq!(
            classify_line("2|nro|20261108|775178|19821213|20261108|+0000"),
            ItemKind::Skip
        );
        assert_eq!(classify_line("nro|*|ipv4|*|271419|summary"), ItemKind::Skip);
        assert_eq!(
            classify_line("iana|ZZ|ipv4|0.0.0.0|16777216|19810901|reserved|ietf|iana"),
            ItemKind::Skip
        );
        assert_eq!(classify_line("arin|US|ipv4"), ItemKind::Skip);
        assert_eq!(
            classify_line("arin|US|ipv4|not-an-ip|24|20010101|assigned|x|e-stats"),
            ItemKind::Skip
        );
    }

    #[test]
    fn host_of_extracts_the_authority() {
        // GIVEN URLs with and without a scheme, with a path
        // WHEN the host is extracted
        assert_eq!(
            host_of("https://rdap.arin.net/registry/ip/1.0.0.0"),
            "rdap.arin.net"
        );
        assert_eq!(host_of("example.com/a/b"), "example.com");
        assert_eq!(host_of("https://h.example/p?x=1#f"), "h.example");
    }

    #[test]
    fn registry_from_host_maps_each_rir_rdap_host() {
        // GIVEN the real RDAP hosts of the five RIRs (with and without the
        // `rdap.` prefix, upper-case tolerated)
        // WHEN each is mapped
        // THEN it resolves to the serving registry
        assert_eq!(registry_from_host("rdap.arin.net"), Some(Registry::Arin));
        assert_eq!(registry_from_host("rdap.ripe.net"), Some(Registry::Ripencc));
        assert_eq!(registry_from_host("rdap.apnic.net"), Some(Registry::Apnic));
        assert_eq!(
            registry_from_host("rdap.lacnic.net"),
            Some(Registry::Lacnic)
        );
        assert_eq!(
            registry_from_host("rdap.afrinic.net"),
            Some(Registry::Afrinic)
        );
        assert_eq!(registry_from_host("RDAP.ARIN.NET"), Some(Registry::Arin));
    }

    #[test]
    fn registry_from_host_is_none_for_a_host_naming_no_rir() {
        // GIVEN a mirror/proxy/test host with no RIR token
        // WHEN mapped
        // THEN nothing can be inferred (the caller must pass --registry)
        assert_eq!(registry_from_host("rdap.example.org"), None);
        assert_eq!(registry_from_host("127.0.0.1"), None);
        assert_eq!(registry_from_host(""), None);
    }

    #[test]
    fn registry_from_host_does_not_match_rir_tokens_inside_longer_labels() {
        // GIVEN hosts that merely *contain* an RIR token inside a longer label
        // WHEN mapped
        // THEN label-wise matching refuses them (no false positives)
        assert_eq!(registry_from_host("calarin.example.net"), None);
        assert_eq!(registry_from_host("ripened-host.example"), None);
        assert_eq!(registry_from_host("notapnic.test"), None);
        // AND the real labels still resolve, including the `ripencc` spelling
        assert_eq!(
            registry_from_host("rdap.ripencc.net"),
            Some(Registry::Ripencc)
        );
        assert_eq!(registry_from_host("www.apnic.net"), Some(Registry::Apnic));
    }

    #[test]
    fn geofeed_href_reads_the_geofeed_link_from_a_network_response() {
        // GIVEN an RDAP ip-network response carrying a geofeed link
        let json = r#"{
            "objectClassName": "ip network",
            "handle": "TEST-RIR",
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "ipVersion": "v4",
            "links": [
                {"value": "https://x/ip/192.0.2.0", "rel": "self", "href": "https://x/ip/192.0.2.0", "type": "application/rdap+json"},
                {"value": "https://x/ip/192.0.2.0", "rel": "geofeed", "href": "https://example.com/geo.csv", "type": "application/geofeed+csv"}
            ]
        }"#;
        let rdap: RdapResponse = serde_json::from_str(json).expect("parse rdap");
        // WHEN the geofeed href is extracted
        // THEN it is the geofeed link's href
        assert_eq!(
            geofeed_href(&rdap).as_deref(),
            Some("https://example.com/geo.csv")
        );
    }

    #[test]
    fn geofeed_href_is_none_without_a_geofeed_link() {
        // GIVEN a network response with only a self link
        let json = r#"{
            "objectClassName": "ip network",
            "handle": "TEST-RIR",
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "ipVersion": "v4",
            "links": [
                {"value": "https://x/ip/192.0.2.0", "rel": "self", "href": "https://x/ip/192.0.2.0", "type": "application/rdap+json"}
            ]
        }"#;
        let rdap: RdapResponse = serde_json::from_str(json).expect("parse rdap");
        // WHEN extracted
        // THEN there is no geofeed
        assert_eq!(geofeed_href(&rdap), None);
    }

    fn rdap(json: &str) -> RdapResponse {
        serde_json::from_str(json).expect("parse rdap")
    }

    /// A same-family ordered `(start, end)` pair from two address literals.
    fn pair(a: &str, b: &str) -> (IpAddr, IpAddr) {
        (
            a.parse().expect("addr parses"),
            b.parse().expect("addr parses"),
        )
    }

    /// A `(signature range, query network)` pair — the two inputs the
    /// per-signature axis is derived from, both optional.
    type SigAndQuery = (Option<(IpAddr, IpAddr)>, Option<(IpAddr, IpAddr)>);

    #[test]
    fn query_network_returns_the_aligned_range() {
        // GIVEN an ip-network response with a CIDR-aligned start/end
        let rdap = rdap(
            r#"{"objectClassName":"ip network","handle":"T","startAddress":"192.0.2.0","endAddress":"192.0.2.255","ipVersion":"v4"}"#,
        );
        // WHEN the query network is extracted
        // THEN it is the start/end pair
        assert_eq!(
            query_network(&rdap),
            Some(("192.0.2.0".parse().unwrap(), "192.0.2.255".parse().unwrap()))
        );
    }

    #[test]
    fn query_network_accepts_a_non_aligned_range() {
        // GIVEN a network whose bounds are not a single CIDR
        let rdap = rdap(
            r#"{"objectClassName":"ip network","startAddress":"192.0.2.1","endAddress":"192.0.2.200","ipVersion":"v4"}"#,
        );
        // WHEN extracted
        // THEN the raw range is preserved (not snapped to a CIDR)
        assert_eq!(
            query_network(&rdap),
            Some(("192.0.2.1".parse().unwrap(), "192.0.2.200".parse().unwrap()))
        );
    }

    #[test]
    fn query_network_is_none_when_bounds_missing_or_unparseable() {
        // GIVEN networks missing a bound or with a non-address value
        let no_start =
            rdap(r#"{"objectClassName":"ip network","endAddress":"192.0.2.255","ipVersion":"v4"}"#);
        let no_end =
            rdap(r#"{"objectClassName":"ip network","startAddress":"192.0.2.0","ipVersion":"v4"}"#);
        let bad = rdap(
            r#"{"objectClassName":"ip network","startAddress":"nope","endAddress":"192.0.2.255","ipVersion":"v4"}"#,
        );
        // WHEN extracted
        // THEN each yields None (undeterminable -> not applicable)
        assert_eq!(query_network(&no_start), None);
        assert_eq!(query_network(&no_end), None);
        assert_eq!(query_network(&bad), None);
    }

    #[test]
    fn query_network_rejects_mixed_family_and_inverted_ranges() {
        // GIVEN a v4-start/v6-end network and an inverted v4 range
        let mixed = rdap(
            r#"{"objectClassName":"ip network","startAddress":"192.0.2.0","endAddress":"2001:db8::","ipVersion":"v4"}"#,
        );
        let inverted = rdap(
            r#"{"objectClassName":"ip network","startAddress":"192.0.2.200","endAddress":"192.0.2.10","ipVersion":"v4"}"#,
        );
        // WHEN extracted
        // THEN both are rejected as malformed
        assert_eq!(query_network(&mixed), None);
        assert_eq!(query_network(&inverted), None);
    }

    #[test]
    fn query_network_is_none_for_non_network_responses() {
        // GIVEN a domain response (not an ip network)
        let rdap = rdap(r#"{"objectClassName":"domain","ldhName":"example.com"}"#);
        // WHEN extracted
        // THEN there is no query network
        assert_eq!(query_network(&rdap), None);
    }

    #[test]
    fn query_network_handles_ipv6_and_single_address_ranges() {
        // GIVEN a v6 network and a single-address (start == end) network
        let v6 = rdap(
            r#"{"objectClassName":"ip network","startAddress":"2001:db8::","endAddress":"2001:db8:0:ffff:ffff:ffff:ffff:ffff","ipVersion":"v6"}"#,
        );
        let single = rdap(
            r#"{"objectClassName":"ip network","startAddress":"192.0.2.7","endAddress":"192.0.2.7","ipVersion":"v4"}"#,
        );
        // WHEN extracted
        // THEN both yield a well-formed same-family ordered range
        assert_eq!(
            query_network(&v6),
            Some((
                "2001:db8::".parse().unwrap(),
                "2001:db8:0:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
            ))
        );
        assert_eq!(
            query_network(&single),
            Some(("192.0.2.7".parse().unwrap(), "192.0.2.7".parse().unwrap()))
        );
    }

    #[test]
    fn query_network_composes_with_classify_prefix() {
        // GIVEN a non-aligned RDAP network 192.0.2.64..191 and three feed
        // prefixes: wholly inside, straddling the lower edge, wholly outside
        let rdap = rdap(
            r#"{"objectClassName":"ip network","startAddress":"192.0.2.64","endAddress":"192.0.2.191","ipVersion":"v4"}"#,
        );
        let qnet = query_network(&rdap);
        // WHEN each prefix is classified against the extracted range
        // THEN the end-to-end contract holds across all three real classes
        assert_eq!(
            geofeed::classify_prefix("192.0.2.100/32".parse().unwrap(), qnet),
            geofeed::GeofeedClaim::Contained
        );
        // prefix 192.0.2.0..127 overlaps 64..127 but spills below the range
        assert_eq!(
            geofeed::classify_prefix("192.0.2.0/25".parse().unwrap(), qnet),
            geofeed::GeofeedClaim::PartiallyOverclaimed
        );
        assert_eq!(
            geofeed::classify_prefix("192.0.3.0/24".parse().unwrap(), qnet),
            geofeed::GeofeedClaim::Overclaimed
        );
    }

    #[test]
    fn signature_range_composes_with_classify_prefix_per_entry() {
        // GIVEN a feed signature over 192.0.2.64..191 and three entry prefixes
        // (mirrors the dequeue's `sig_range = signature.map(|s| (s.start, s.end))`)
        let sig = crate::geofeed::RpkiSignature {
            start: "192.0.2.64".parse().unwrap(),
            end: "192.0.2.191".parse().unwrap(),
            base64: "QUJD".into(),
            start_line: 2,
            end_line: 4,
        };
        let sig_range = Some((sig.start, sig.end));
        // WHEN each entry prefix is classified against the signature range
        // THEN the per-entry sig_claim matches the containment contract
        assert_eq!(
            geofeed::classify_prefix("192.0.2.100/32".parse().unwrap(), sig_range),
            geofeed::GeofeedClaim::Contained
        );
        assert_eq!(
            geofeed::classify_prefix("192.0.2.0/25".parse().unwrap(), sig_range),
            geofeed::GeofeedClaim::PartiallyOverclaimed
        );
        assert_eq!(
            geofeed::classify_prefix("192.0.3.0/24".parse().unwrap(), sig_range),
            geofeed::GeofeedClaim::Overclaimed
        );
    }

    #[test]
    fn unsigned_feed_yields_not_applicable_sig_claim() {
        // GIVEN an unsigned feed (sig_range is None)
        // WHEN an entry prefix is classified
        // THEN the sig_claim is not applicable
        assert_eq!(
            geofeed::classify_prefix("192.0.2.0/24".parse().unwrap(), None),
            geofeed::GeofeedClaim::NotApplicable
        );
    }

    #[test]
    fn signature_range_classifies_against_the_query_network() {
        // GIVEN a query network of 192.0.2.0..255 and three signature ranges:
        // wholly inside, spilling above, wholly disjoint (the per-signature axis
        // — subject is the signature, not a line)
        let rdap = rdap(
            r#"{"objectClassName":"ip network","startAddress":"192.0.2.0","endAddress":"192.0.2.255","ipVersion":"v4"}"#,
        );
        let qnet = query_network(&rdap);
        // WHEN each signature range is classified against it
        // THEN the three real classes come out as expected
        assert_eq!(
            geofeed::classify_range(Some(pair("192.0.2.64", "192.0.2.128")), qnet),
            geofeed::GeofeedClaim::Contained
        );
        assert_eq!(
            geofeed::classify_range(Some(pair("192.0.2.128", "192.0.3.64")), qnet),
            geofeed::GeofeedClaim::PartiallyOverclaimed
        );
        assert_eq!(
            geofeed::classify_range(Some(pair("198.51.100.0", "198.51.100.255")), qnet),
            geofeed::GeofeedClaim::Overclaimed
        );
    }

    #[test]
    fn signed_feed_without_a_query_network_is_not_applicable() {
        // GIVEN a well-formed signature but a non-network RDAP response
        let rdap = rdap(r#"{"objectClassName":"domain","ldhName":"example.com"}"#);
        let qnet = query_network(&rdap);
        let sig_range = Some(pair("192.0.2.0", "192.0.2.255"));
        // WHEN the signature is classified against the absent network
        // THEN nothing can be said — and note this is a *signed* feed, so it is
        // counted in geofeeds_signed while contributing to not_applicable
        assert_eq!(
            geofeed::classify_range(sig_range, qnet),
            geofeed::GeofeedClaim::NotApplicable
        );
    }

    #[test]
    fn tally_sig_query_claim_routes_each_class_to_its_counter() {
        // GIVEN an empty stats set
        let mut stats = DequeueStats::default();
        // WHEN each claim class is tallied once
        tally_sig_query_claim(&mut stats, geofeed::GeofeedClaim::Contained);
        tally_sig_query_claim(&mut stats, geofeed::GeofeedClaim::PartiallyOverclaimed);
        tally_sig_query_claim(&mut stats, geofeed::GeofeedClaim::Overclaimed);
        tally_sig_query_claim(&mut stats, geofeed::GeofeedClaim::NotApplicable);
        // THEN each landed in exactly its own counter, none cross-wired
        assert_eq!(stats.sig_query_contained, 1);
        assert_eq!(stats.sig_query_partially_overclaimed, 1);
        assert_eq!(stats.sig_query_overclaimed, 1);
        assert_eq!(stats.sig_query_not_applicable, 1);
    }

    #[test]
    fn sig_query_tallies_sum_to_geofeeds_signed() {
        // GIVEN a mixed batch: contained, spilling, disjoint, signed-but-no-query-
        // network, and two unsigned feeds (which must not be counted at all)
        let q = Some(pair("192.0.2.0", "192.0.2.255"));
        let batch: [SigAndQuery; 6] = [
            (Some(pair("192.0.2.64", "192.0.2.128")), q),
            (Some(pair("192.0.2.128", "192.0.3.64")), q),
            (Some(pair("198.51.100.0", "198.51.100.255")), q),
            (Some(pair("192.0.2.0", "192.0.2.255")), None),
            (None, q),
            (None, None),
        ];
        let mut stats = DequeueStats::default();
        // WHEN driven through `tally_signed_feed` — the same function
        // `process_ip` calls, so the invariant is exercised against the code
        // that actually owns it rather than a copy of its shape. The unsigned
        // feeds are skipped exactly as the caller skips them.
        for (sig_range, qnet) in batch {
            if sig_range.is_some() {
                tally_signed_feed(&mut stats, sig_range, qnet);
            }
        }
        // THEN the four counters sum to the signed-feed total, and the unsigned
        // feeds left no trace
        let sum = stats.sig_query_contained
            + stats.sig_query_partially_overclaimed
            + stats.sig_query_overclaimed
            + stats.sig_query_not_applicable;
        assert_eq!(stats.geofeeds_signed, 4, "four of the six feeds are signed");
        assert_eq!(
            sum, stats.geofeeds_signed,
            "sig_query_* must sum to geofeeds_signed"
        );
        assert_eq!(stats.sig_query_contained, 1);
        assert_eq!(stats.sig_query_partially_overclaimed, 1);
        assert_eq!(stats.sig_query_overclaimed, 1);
        assert_eq!(stats.sig_query_not_applicable, 1);
    }

    #[test]
    fn sig_query_counters_fold_across_worker_stats() {
        // GIVEN two workers' stats each holding one of every class
        let mut a = DequeueStats::default();
        let mut b = DequeueStats::default();
        for s in [&mut a, &mut b] {
            let q = pair("192.0.2.0", "192.0.2.255");
            tally_signed_feed(s, Some(pair("192.0.2.64", "192.0.2.128")), Some(q));
            tally_signed_feed(s, Some(pair("192.0.2.128", "192.0.3.64")), Some(q));
            tally_signed_feed(s, Some(pair("198.51.100.0", "198.51.100.255")), Some(q));
            tally_signed_feed(s, Some(q), None);
        }
        // WHEN the per-registry stats are aggregated
        a += b;
        // THEN every counter is carried (guards against a missed AddAssign arm)
        assert_eq!(a.geofeeds_signed, 8);
        assert_eq!(a.sig_query_contained, 2);
        assert_eq!(a.sig_query_partially_overclaimed, 2);
        assert_eq!(a.sig_query_overclaimed, 2);
        assert_eq!(a.sig_query_not_applicable, 2);
    }

    #[test]
    fn classify_status_splits_storable_absent_rejected_and_retryable() {
        // GIVEN the status codes an RDAP server may answer with
        // WHEN each is classified
        // THEN 2xx is storable, 404 is permanently absent, the auth/method
        // refusals are permanently rejected, and everything else is a
        // transient server failure (never stored as if it were good)
        assert_eq!(classify_status(200), StatusOutcome::Found);
        assert_eq!(classify_status(204), StatusOutcome::Found);
        assert_eq!(classify_status(299), StatusOutcome::Found);
        assert_eq!(classify_status(404), StatusOutcome::NotFound);
        for status in [401, 403, 405, 406, 410] {
            assert_eq!(
                classify_status(status),
                StatusOutcome::Rejected,
                "{status} is a permanent refusal and must not consume retries"
            );
        }
        for status in [100, 301, 302, 400, 421, 422, 429, 500, 502, 503] {
            assert_eq!(
                classify_status(status),
                StatusOutcome::Retryable,
                "{status} must not be treated as a success"
            );
        }
    }

    #[test]
    fn a_gone_or_rejected_geofeed_is_permanently_unreachable() {
        // GIVEN the statuses a geofeed host may answer with
        // WHEN checked for permanence
        // THEN the same permanent set the RDAP query applies (404 and the
        // auth/method refusals); everything else may clear and stays
        // retryable
        assert!(geofeed_status_permanent(404));
        for status in [401, 403, 405, 406, 410] {
            assert!(
                geofeed_status_permanent(status),
                "{status} is a permanent refusal and must not consume retries"
            );
        }
        for status in [400, 421, 429, 500, 502, 503] {
            assert!(
                !geofeed_status_permanent(status),
                "{status} may clear, so the geofeed fetch must stay retryable"
            );
        }
    }

    #[test]
    fn failure_display_leads_with_the_url_so_last_error_is_replayable() {
        // GIVEN a failure that knows the RDAP query URL
        let failure = ItemFailure::at(
            FailureStage::RdapStatus,
            "https://rdap.apnic.net/ip/1.0.0.0",
            "rdap http status 503",
        );
        // WHEN rendered (this string is what `mark_failed` persists)
        let text = failure.to_string();
        // THEN the URL leads, so a dead queue row names a request to re-run
        assert_eq!(
            text,
            "https://rdap.apnic.net/ip/1.0.0.0: rdap http status 503"
        );
        assert_eq!(failure.url_field(), "https://rdap.apnic.net/ip/1.0.0.0");
    }

    #[test]
    fn failure_without_a_url_says_so_explicitly() {
        // GIVEN a bootstrap-stage failure: no RDAP request was ever issued
        let failure = ItemFailure::from_client_error(RdapClientError::BootstrapUnavailable);
        // WHEN rendered
        let text = failure.to_string();
        // THEN the missing URL is stated rather than silently blank
        assert!(
            text.contains("no request url recorded"),
            "expected the no-url marker, got {text}"
        );
        assert!(
            text.contains("Bootstrap unavailable"),
            "the underlying reason must survive, got {text}"
        );
        assert_eq!(failure.url_field(), "unknown");
    }

    #[test]
    fn url_is_recovered_from_a_parse_failure() {
        // GIVEN a body that failed to parse, carrying the request URI it came from
        let http_data = HttpData::now()
            .scheme("https".to_string())
            .host("rdap.example".to_string())
            .request_uri("https://rdap.example/ip/192.0.2.1".to_string())
            .build();
        let parse_error = serde_json::from_str::<serde_json::Value>("<html>not rdap</html>")
            .expect_err("fixture must not parse as JSON");
        let err = RdapClientError::ParsingError(Box::new(ParsingErrorInfo {
            text: "<html>not rdap</html>".to_string(),
            http_data,
            error: parse_error,
        }));
        // WHEN the URL is recovered for the failure log
        // THEN it is the recorded request URI, not just the host
        assert_eq!(
            url_from_client_error(&err).as_deref(),
            Some("https://rdap.example/ip/192.0.2.1")
        );
    }

    #[tokio::test]
    async fn url_is_recovered_from_a_transport_failure() {
        // GIVEN a port that was just released: connecting to it is refused
        // immediately, rather than possibly black-holed by a firewall rule on
        // low ports (which would hang this test instead of failing it).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a free port");
        let url = format!(
            "http://{}/registry/ip/192.0.2.1",
            listener.local_addr().expect("listener addr")
        );
        drop(listener);

        let client = reqwest::Client::new();
        let err = client
            .get(&url)
            .send()
            .await
            .expect_err("nothing holds the port, so the connect must fail");

        // WHEN the transport error is wrapped for the failure log
        let failure = ItemFailure::from_client_error(RdapClientError::Client(err));
        // THEN the URL the request was aimed at survives the wrap
        assert_eq!(failure.url_field(), url);
    }

    #[test]
    fn a_parse_failure_keeps_the_serde_message_that_explains_it() {
        // GIVEN a body the client could not parse as RDAP JSON
        let http_data = HttpData::now()
            .scheme("https".to_string())
            .host("rdap.example".to_string())
            .request_uri("https://rdap.example/ip/192.0.2.1".to_string())
            .build();
        let err = RdapClientError::ParsingError(Box::new(ParsingErrorInfo {
            text: "<html>not rdap</html>".to_string(),
            http_data,
            error: serde_json::from_str::<serde_json::Value>("<html>not rdap</html>")
                .expect_err("fixture must not parse as JSON"),
        }));
        // WHEN wrapped for the failure log (the client's own Display is the
        // fixed string "Error parsing response", which explains nothing)
        let failure = ItemFailure::from_client_error(err);
        let text = failure.to_string();
        // THEN the persisted text carries the URL and the real serde message
        assert!(
            text.starts_with("https://rdap.example/ip/192.0.2.1: "),
            "the url must lead, got {text}"
        );
        assert!(
            text.contains("rdap response parse failed"),
            "the failure must say what kind of parse failed, got {text}"
        );
        assert!(
            text.contains("expected") || text.contains("line"),
            "the serde explanation must survive, got {text}"
        );
        // AND the original client error is still reachable down the chain
        assert!(
            format!("{:?}", failure.source.source()).contains("ParsingError"),
            "the client error must remain in the source chain"
        );
    }

    #[test]
    fn a_non_rdap_body_reports_no_url_because_the_error_carries_none() {
        // GIVEN a body that parsed as JSON but is not a valid RDAP document.
        // This failure happens *after* the request, yet `RdapResponseError`
        // keeps no HTTP data, so the URL is unrecoverable by design.
        let err = RdapClientError::Response(RdapResponseError::UnknownRdapResponse);
        // WHEN the URL is recovered for the failure log
        // THEN nothing is available, and the log will show `url=unknown`
        assert_eq!(url_from_client_error(&err), None);
        assert_eq!(ItemFailure::from_client_error(err).url_field(), "unknown");
    }

    #[test]
    fn classify_client_error_splits_parse_from_transport() {
        // A fresh `serde_json::Error` per use (the type is not `Clone`).
        let serde_err = || {
            serde_json::from_str::<serde_json::Value>("{ not json")
                .expect_err("fixture must not parse as JSON")
        };
        let http_data = HttpData::now()
            .scheme("https".to_string())
            .host("rdap.example".to_string())
            .request_uri("https://rdap.example/ip/192.0.2.1".to_string())
            .build();

        // GIVEN a body that is not valid JSON at all
        // WHEN classified
        // THEN it is a `parse` failure
        let parsing = RdapClientError::ParsingError(Box::new(ParsingErrorInfo {
            text: "<html>not rdap</html>".to_string(),
            http_data,
            error: serde_err(),
        }));
        assert_eq!(
            classify_client_error(&parsing),
            (RdapErrorKind::Parse, "parse")
        );

        // GIVEN a bare serde error decoding an RDAP object
        // THEN it is `serde` under Parse
        assert_eq!(
            classify_client_error(&RdapClientError::Json(serde_err())),
            (RdapErrorKind::Parse, "serde")
        );

        // GIVEN a body with a missing/unknown `objectClassName`
        // WHEN classified
        // THEN it is a Parse failure, NOT transport — the body came back, it
        // just is not a valid RDAP document (the bug this guards against).
        assert_eq!(
            classify_client_error(&RdapClientError::Response(
                RdapResponseError::UnknownRdapResponse
            )),
            (RdapErrorKind::Parse, "unknown_response")
        );

        // GIVEN the remaining `RdapResponseError` sub-codes
        // THEN each maps to its own Parse code
        assert_eq!(
            classify_client_error(&RdapClientError::Response(
                RdapResponseError::WrongJsonType("'objectClassName' is not a string".to_string())
            )),
            (RdapErrorKind::Parse, "wrong_json_type")
        );
        assert_eq!(
            classify_client_error(&RdapClientError::Response(RdapResponseError::SerdeJson(
                serde_err()
            ))),
            (RdapErrorKind::Parse, "serde")
        );
        let addr_err = "not-an-ip".parse::<std::net::IpAddr>().unwrap_err();
        assert_eq!(
            classify_client_error(&RdapClientError::Response(RdapResponseError::AddrParse(
                addr_err
            ))),
            (RdapErrorKind::Parse, "addr_parse")
        );
        let cidr_err = "nope".parse::<cidr::IpCidr>().unwrap_err();
        assert_eq!(
            classify_client_error(&RdapClientError::Response(RdapResponseError::CidrParse(
                cidr_err
            ))),
            (RdapErrorKind::Parse, "cidr_parse")
        );
        assert_eq!(
            classify_client_error(&RdapClientError::Response(
                RdapResponseError::InvalidNetworkType
            )),
            (RdapErrorKind::Parse, "invalid_network_type")
        );

        // GIVEN a bootstrap miss (no server to ask)
        // THEN it is Transport/bootstrap
        assert_eq!(
            classify_client_error(&RdapClientError::BootstrapUnavailable),
            (RdapErrorKind::Transport, "bootstrap")
        );

        // GIVEN an unrelated request error
        // THEN it falls to the transport catch-all
        let io = RdapClientError::IoError(std::io::Error::other("connection reset"));
        assert_eq!(
            classify_client_error(&io),
            (RdapErrorKind::Transport, "transport")
        );
    }

    #[test]
    fn a_parse_failure_is_permanent_but_a_transport_failure_is_not() {
        // GIVEN a body that came back but is not a valid RDAP document
        let unparseable = RdapClientError::Response(RdapResponseError::UnknownRdapResponse);
        // WHEN wrapped for the failure path
        // THEN it is permanent: the server's bytes will not change between
        // retries, so the job must not burn the ladder on it
        assert!(ItemFailure::from_client_error(unparseable).permanent);

        // GIVEN the other parse-shaped variants
        let serde_err = || {
            serde_json::from_str::<serde_json::Value>("{ not json")
                .expect_err("fixture must not parse as JSON")
        };
        // THEN each is permanent too
        for err in [
            RdapClientError::Json(serde_err()),
            RdapClientError::Response(RdapResponseError::SerdeJson(serde_err())),
            RdapClientError::Response(RdapResponseError::WrongJsonType("x".to_string())),
            RdapClientError::Response(RdapResponseError::AddrParse(
                "nope".parse::<std::net::IpAddr>().unwrap_err(),
            )),
            RdapClientError::Response(RdapResponseError::CidrParse(
                "nope".parse::<cidr::IpCidr>().unwrap_err(),
            )),
            RdapClientError::Response(RdapResponseError::InvalidNetworkType),
        ] {
            assert!(
                ItemFailure::from_client_error(err).permanent,
                "a Parse-classified client error must be permanent"
            );
        }

        // GIVEN a bootstrap miss and a transport failure
        // THEN neither is permanent: both may clear on a later attempt
        assert!(!ItemFailure::from_client_error(RdapClientError::BootstrapUnavailable).permanent);
        assert!(
            !ItemFailure::from_client_error(RdapClientError::IoError(std::io::Error::other(
                "connection reset"
            )))
            .permanent
        );
    }

    #[test]
    fn the_permanent_constructor_marks_the_failure_and_at_does_not() {
        // GIVEN a failure built through each constructor
        // WHEN the permanence flag is read
        // THEN `permanent_at` sets it and `at` leaves the failure retryable
        assert!(
            ItemFailure::permanent_at(FailureStage::Geofeed, "https://h/geo.csv", "gone").permanent
        );
        assert!(!ItemFailure::at(FailureStage::Geofeed, "https://h/geo.csv", "timeout").permanent);
    }

    #[test]
    fn not_found_and_failed_counters_fold_across_worker_stats() {
        // GIVEN two per-registry workers, one of which saw three 404s and a
        // failure, the other four 404s and two failures
        let mut a = DequeueStats {
            not_found: 3,
            failed: 1,
            ..Default::default()
        };
        let b = DequeueStats {
            not_found: 4,
            failed: 2,
            ..Default::default()
        };
        // WHEN the workers are aggregated
        a += b;
        // THEN both new counters are carried (guards a missed AddAssign arm)
        assert_eq!(a.not_found, 7);
        assert_eq!(a.failed, 3);
    }

    /// The four stage counters as one tuple, so a routing test can compare all
    /// of them at once.
    fn stage_counts(s: &DequeueStats) -> (usize, usize, usize, usize) {
        (
            s.rdap_failed,
            s.rdap_status_failed,
            s.geofeed_failed,
            s.store_failed,
        )
    }

    #[test]
    fn count_failure_routes_each_stage_to_its_own_counter() {
        // GIVEN a fresh set of stats and one retryable failure tallied under a stage
        let tally = |stage: FailureStage| {
            let mut s = DequeueStats::default();
            s.count_failure(stage, false);
            s
        };
        // WHEN each stage is tallied in turn
        // THEN only that stage's counter moves — a geofeed outage must not
        // look like an RDAP outage
        assert_eq!(stage_counts(&tally(FailureStage::Rdap)), (1, 0, 0, 0));
        assert_eq!(stage_counts(&tally(FailureStage::RdapStatus)), (0, 1, 0, 0));
        assert_eq!(stage_counts(&tally(FailureStage::Geofeed)), (0, 0, 1, 0));
        assert_eq!(stage_counts(&tally(FailureStage::Store)), (0, 0, 0, 1));
        // AND the total tracks every one of them, with nothing marked permanent
        for stage in [
            FailureStage::Rdap,
            FailureStage::RdapStatus,
            FailureStage::Geofeed,
            FailureStage::Store,
        ] {
            assert_eq!(tally(stage).failed, 1, "{stage} must still count as failed");
            assert_eq!(
                tally(stage).failed_permanent,
                0,
                "{stage} retryable failure must not count as permanent"
            );
        }
    }

    #[test]
    fn a_permanent_failure_bumps_its_stage_and_the_permanent_counter() {
        // GIVEN a permanent failure at each stage
        let tally = |stage: FailureStage| {
            let mut s = DequeueStats::default();
            s.count_failure(stage, true);
            s
        };
        // WHEN tallied
        // THEN it lands in the stage counter (permanent is a subset of failed,
        // not a replacement for the stage attribution)
        assert_eq!(stage_counts(&tally(FailureStage::Rdap)), (1, 0, 0, 0));
        assert_eq!(stage_counts(&tally(FailureStage::RdapStatus)), (0, 1, 0, 0));
        assert_eq!(stage_counts(&tally(FailureStage::Geofeed)), (0, 0, 1, 0));
        assert_eq!(stage_counts(&tally(FailureStage::Store)), (0, 0, 0, 1));
        for stage in [
            FailureStage::Rdap,
            FailureStage::RdapStatus,
            FailureStage::Geofeed,
            FailureStage::Store,
        ] {
            let s = tally(stage);
            assert_eq!(s.failed, 1, "{stage} permanent failure still failed");
            assert_eq!(
                s.failed_permanent, 1,
                "{stage} permanent failure must count as permanent"
            );
        }
    }

    #[test]
    fn stage_counters_always_sum_to_the_failed_total() {
        // GIVEN a run that failed at every stage, several times over, some
        // permanently and some transiently
        let mut s = DequeueStats::default();
        for (stage, permanent) in [
            (FailureStage::Rdap, true),
            (FailureStage::Rdap, false),
            (FailureStage::RdapStatus, true),
            (FailureStage::Geofeed, false),
            (FailureStage::Geofeed, true),
            (FailureStage::Geofeed, false),
            (FailureStage::Store, false),
        ] {
            s.count_failure(stage, permanent);
        }
        // THEN the split is as expected and `failed` is exactly their sum, so a
        // consumer reading only `failed` sees nothing missed by the split
        assert_eq!(stage_counts(&s), (2, 1, 3, 1));
        assert_eq!(s.failed, s.stage_total());
        assert_eq!(s.failed, 7);
        // AND the permanent subset counts exactly the permanent tallies
        assert_eq!(s.failed_permanent, 3);
    }

    #[test]
    fn stage_counters_fold_across_worker_stats() {
        // GIVEN two workers that failed at different stages, some permanently
        let mut a = DequeueStats::default();
        a.count_failure(FailureStage::Rdap, true);
        a.count_failure(FailureStage::Rdap, false);
        a.count_failure(FailureStage::Geofeed, false);
        let mut b = DequeueStats::default();
        b.count_failure(FailureStage::RdapStatus, true);
        b.count_failure(FailureStage::Store, false);
        b.count_failure(FailureStage::Store, false);
        b.count_failure(FailureStage::Store, true);
        // WHEN the workers are aggregated
        a += b;
        // THEN every stage counter and the permanent subset is carried (guards
        // a missed AddAssign arm) and the total still equals the stage sum
        assert_eq!(stage_counts(&a), (2, 1, 1, 3));
        assert_eq!(a.failed, 7);
        assert_eq!(a.failed_permanent, 3);
    }

    #[test]
    fn a_client_error_is_always_attributed_to_the_rdap_stage() {
        // GIVEN a failure raised at the RDAP query call, whatever its variant
        let bootstrap = ItemFailure::from_client_error(RdapClientError::BootstrapUnavailable);
        // THEN it belongs to the query stage, not to a downstream one
        assert_eq!(bootstrap.stage, FailureStage::Rdap);
        // AND a failure built with an explicit stage keeps exactly that stage
        assert_eq!(
            ItemFailure::at(FailureStage::Geofeed, "http://example/geo", "boom").stage,
            FailureStage::Geofeed
        );
    }

    #[test]
    fn failure_stage_display_is_the_stable_counter_suffix() {
        // GIVEN each stage
        // WHEN it is rendered
        // THEN the names are pinned: they are the counter suffixes in the
        // summary JSON and the `stage` field on every failure log line, so
        // renaming one is a change an operator would notice
        assert_eq!(FailureStage::Rdap.to_string(), "rdap");
        assert_eq!(FailureStage::RdapStatus.to_string(), "rdap_status");
        assert_eq!(FailureStage::Geofeed.to_string(), "geofeed");
        assert_eq!(FailureStage::Store.to_string(), "store");
    }

    /// Build a fake-clock keyed limiter with the same shape as `HostRateLimiter`
    /// so burst/refill semantics can be tested deterministically.
    fn mock_limiter(
        requests_per_min: u32,
        burst: u32,
    ) -> (
        FakeRelativeClock,
        RateLimiter<String, DashMapStateStore<String>, FakeRelativeClock, NoOpMiddleware<Nanos>>,
    ) {
        let clock = FakeRelativeClock::default();
        let limiter = RateLimiter::dashmap_with_clock(
            quota_for(requests_per_min, burst).expect("valid quota"),
            clock.clone(),
        );
        (clock, limiter)
    }

    #[test]
    fn quota_rejects_zero_rate_or_burst() {
        // GIVEN a zero rate and a zero burst
        // WHEN building the quota
        // THEN each is rejected with the matching error
        assert!(matches!(quota_for(0, 1), Err(RateLimitError::ZeroRate)));
        assert!(matches!(quota_for(1, 0), Err(RateLimitError::ZeroBurst)));
        // AND a valid pair is accepted
        assert!(quota_for(6, 1).is_ok());
    }

    #[test]
    fn burst_allows_immediate_queries_then_blocks_until_refill() {
        // GIVEN a 60/min (1 per second) limiter with burst 3 on a mock clock
        let (clock, limiter) = mock_limiter(60, 3);
        // WHEN the host is queried three times back to back
        // THEN all pass on the initial burst
        for _ in 0..3 {
            assert!(limiter.check_key(&"h".to_string()).is_ok());
        }
        // AND an immediate fourth query is blocked
        assert!(limiter.check_key(&"h".to_string()).is_err());
        // AND after one refill period a query passes again
        clock.advance(Duration::from_secs(1));
        assert!(limiter.check_key(&"h".to_string()).is_ok());
    }

    #[test]
    fn sustained_rate_holds_over_many_queries() {
        // GIVEN a 60/min burst-1 limiter on a mock clock
        let (clock, limiter) = mock_limiter(60, 1);
        // WHEN ten queries are made, advancing the clock one second at a time
        // only while blocked
        let mut advances = 0;
        for _ in 0..10 {
            while limiter.check_key(&"h".to_string()).is_err() {
                clock.advance(Duration::from_secs(1));
                advances += 1;
            }
        }
        // THEN exactly 9 one-second refill periods were needed (the first
        // query rides on the initial cell)
        assert_eq!(advances, 9);
    }

    #[test]
    fn buckets_are_isolated_per_host() {
        // GIVEN a 60/min burst-1 limiter whose only cell for host "a" is spent
        let (_clock, limiter) = mock_limiter(60, 1);
        assert!(limiter.check_key(&"a".to_string()).is_ok());
        assert!(limiter.check_key(&"a".to_string()).is_err());
        // WHEN host "b" is queried
        // THEN it is unaffected by "a"'s exhausted bucket
        assert!(limiter.check_key(&"b".to_string()).is_ok());
    }

    #[tokio::test]
    async fn wait_for_blocks_until_the_bucket_refills() {
        // GIVEN a real-clock 600/min (1 per 100 ms) burst-1 limiter
        let limiter = HostRateLimiter::new(600, 1).expect("valid quota");
        // WHEN the same host is queried twice back to back
        limiter.wait_for("h").await;
        let start = Instant::now();
        limiter.wait_for("h").await;
        // THEN the second wait was at least ~one refill period
        assert!(
            start.elapsed() >= Duration::from_millis(95),
            "expected >= ~100ms spacing, got {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn wait_for_serves_a_burst_then_blocks_through_the_wrapper() {
        // GIVEN a real-clock 60/min (1 per second) limiter with burst 3
        let limiter = HostRateLimiter::new(60, 3).expect("valid quota");
        // WHEN three queries are made back to back
        let start = Instant::now();
        for _ in 0..3 {
            limiter.wait_for("h").await;
        }
        // THEN the burst is served near-instantly (well under one refill)
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "burst of 3 should be instant, got {:?}",
            start.elapsed()
        );
        // AND a fourth query blocks for ~one refill period
        let start = Instant::now();
        limiter.wait_for("h").await;
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "4th call should block ~1s, got {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn wait_for_lets_unknown_hosts_through_immediately() {
        // GIVEN a fresh limiter
        let limiter = HostRateLimiter::new(1, 1).expect("valid quota");
        // WHEN an unknown host is waited on
        let start = Instant::now();
        limiter.wait_for("fresh").await;
        // THEN it did not block
        assert!(start.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn effective_for_falls_back_to_global_burst_when_override_omits_it() {
        // GIVEN an override with no burst and a global with burst 7
        let mut map = HashMap::new();
        map.insert(
            Registry::Arin,
            RateLimitOverride {
                requests_per_min: 42,
                burst: None,
            },
        );
        let global = RateLimitSpec {
            requests_per_min: 6,
            burst: 7,
        };
        // WHEN resolving the effective rate for arin
        let eff = effective_for(&map, Registry::Arin, global);
        // THEN the rate is the override's and the burst is the global's
        assert_eq!(
            eff,
            RateLimitSpec {
                requests_per_min: 42,
                burst: 7
            }
        );
        // AND a registry with no override gets the global wholesale
        assert_eq!(effective_for(&map, Registry::Apnic, global), global);
    }

    // ---- hourly metrics rollup -------------------------------------------

    use chrono::TimeZone;

    /// 2026-12-06 10:00:00 UTC — the hour the rollup tests are built around.
    fn h10() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 6, 10, 0, 0).unwrap()
    }

    /// 2026-12-06 11:00:00 UTC — the hour after [`h10`].
    fn h11() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 6, 11, 0, 0).unwrap()
    }

    /// A config carrying only what the rollup reads: the rate it stamps and
    /// the metrics switch that turns it on.
    fn rollup_config(rpm: u32, burst: u32) -> DequeueConfig {
        DequeueConfig {
            requests_per_min: rpm,
            burst,
            lease: Duration::from_secs(60),
            max_attempts: 3,
            retry_backoff: Duration::from_secs(1),
            claim_batch: 10,
            dry_run: false,
            max_items: None,
            idle_poll: Some(Duration::from_secs(30)),
            run_id: None,
            registry: Registry::Arin,
            stale_sweep: None,
            metrics: Some(MetricsConfig { keep_days: 7 }),
        }
    }

    #[test]
    fn the_rollups_bucket_is_the_stores_hour_truncation() {
        // GIVEN an instant inside 2026-12-06 10:00 UTC
        let mid = Utc.with_ymd_and_hms(2026, 12, 6, 10, 37, 12).unwrap();
        // WHEN a rollup opens on it
        let rollup = HourlyRollup::new(mid, &rollup_config(14, 2));
        // THEN the bucket is the exact hour start the store expects, so the
        // row it writes merges with any other writer's row for the same hour
        assert_eq!(rollup.bucket, metrics::hour_bucket(mid));
        assert_eq!(rollup.bucket, h10());
    }

    #[test]
    fn counter_delta_saturates_instead_of_wrapping() {
        // GIVEN counters that moved forwards, and one that moved backwards
        // THEN the forward move is reported and the backward one clamps at zero
        assert_eq!(counter_delta(10, 3), 7);
        assert_eq!(counter_delta(3, 10), 0);
        assert_eq!(counter_delta(0, 0), 0);
    }

    #[test]
    fn hour_delta_reports_only_what_changed_since_the_mark() {
        // GIVEN a mark with some work already recorded
        let mark = DequeueStats {
            processed: 10,
            saved: 7,
            failed: 2,
            rdap_status_failed: 2,
            ..DequeueStats::default()
        };
        // AND a later snapshot where several counters moved and others did not
        let now = DequeueStats {
            processed: 26,
            saved: 20,
            not_found: 3,
            failed: 5,
            rdap_status_failed: 4,
            geofeeds: 4,
            geofeeds_new: 1,
            geofeeds_changed: 2,
            geofeeds_cleared: 3,
            geofeed_unchanged: 4,
            ..mark
        };
        // WHEN the window delta is taken over a 100s window, 30s of it idle
        let d = hour_delta(
            &mark,
            &now,
            Duration::from_secs(100),
            Duration::from_secs(30),
            14,
            2,
        );
        // THEN only the increments are reported
        assert_eq!(d.processed, 16);
        assert_eq!(d.saved, 13);
        assert_eq!(d.not_found, 3);
        assert_eq!(d.failed, 3);
        assert_eq!(d.rdap_status_failed, 2);
        assert_eq!(d.geofeeds, 4);
        // AND the geofeed change counters map through (note `geofeed_unchanged`
        // feeds the `geofeeds_unchanged` column)
        assert_eq!(d.geofeeds_new, 1);
        assert_eq!(d.geofeeds_changed, 2);
        assert_eq!(d.geofeeds_cleared, 3);
        assert_eq!(d.geofeeds_unchanged, 4);
        // AND untouched counters stay zero rather than re-reporting the mark
        assert_eq!(d.rdap_failed, 0);
        assert_eq!(d.store_failed, 0);
        // AND busy is the window minus the parked idle
        assert_eq!(d.busy_secs, 70.0);
        assert_eq!(d.idle_secs, 30.0);
        // AND the configured rate is stamped through
        assert_eq!(d.requests_per_min, 14);
        assert_eq!(d.burst, 2);
    }

    #[test]
    fn hour_delta_never_reports_negative_busy_time() {
        // GIVEN a window shorter than the idle time attributed to it
        let mark = DequeueStats::default();
        // WHEN the delta is taken
        let d = hour_delta(
            &mark,
            &mark,
            Duration::from_secs(10),
            Duration::from_secs(40),
            6,
            1,
        );
        // THEN busy saturates at zero instead of going negative
        assert_eq!(d.busy_secs, 0.0);
        assert_eq!(d.idle_secs, 40.0);
    }

    #[test]
    fn rollup_stays_open_inside_the_same_hour() {
        // GIVEN a rollup opened at 10:00 that has counted some work
        let mut rollup = HourlyRollup::new(h10(), &rollup_config(14, 2));
        let stats = DequeueStats {
            processed: 5,
            ..DequeueStats::default()
        };
        // WHEN checked at the very end of the same hour
        let late = Utc.with_ymd_and_hms(2026, 12, 6, 10, 59, 59).unwrap();
        // THEN nothing closes and nothing is consumed
        assert!(rollup.close_if_needed(late, &stats).is_none());
        assert_eq!(rollup.bucket, h10());
        assert_eq!(rollup.mark, DequeueStats::default());
    }

    #[test]
    fn rollup_closes_the_hour_it_was_holding() {
        // GIVEN a rollup that opened in hour 10 and has counted work
        let mut rollup = HourlyRollup::new(h10(), &rollup_config(14, 2));
        let stats = DequeueStats {
            processed: 5,
            saved: 4,
            ..DequeueStats::default()
        };
        // WHEN the clock moves a second past the hour-11 boundary
        let just_after = Utc.with_ymd_and_hms(2026, 12, 6, 11, 0, 1).unwrap();
        let closed = rollup
            .close_if_needed(just_after, &stats)
            .expect("hour should close");
        // THEN the closed bucket is hour 10, carrying the work done in it
        assert_eq!(closed.bucket, h10());
        assert_eq!(closed.delta.processed, 5);
        assert_eq!(closed.delta.saved, 4);
        assert_eq!(closed.delta.requests_per_min, 14);
        // AND the rollup has re-opened on the truncated hour 11, mark advanced
        assert_eq!(rollup.bucket, h11());
        assert_eq!(rollup.mark, stats);
        // AND the same hour does not close a second time
        assert!(rollup.close_if_needed(just_after, &stats).is_none());
    }

    #[test]
    fn rollup_closes_only_the_held_hour_across_a_multi_hour_jump() {
        // GIVEN a rollup that opened in hour 10 (a long sweep spanned hours)
        let mut rollup = HourlyRollup::new(h10(), &rollup_config(14, 2));
        // WHEN the clock is suddenly in hour 13
        let h13 = Utc.with_ymd_and_hms(2026, 12, 6, 13, 0, 0).unwrap();
        let closed = rollup
            .close_if_needed(h13, &DequeueStats::default())
            .expect("hour should close");
        // THEN only hour 10 is emitted: 11 and 12 had no heartbeat, so they
        // get no row, which is exactly "no worker ran in that hour"
        assert_eq!(closed.bucket, h10());
        assert_eq!(rollup.bucket, h13);
    }

    #[test]
    fn rollup_idle_parks_land_in_the_closed_hour() {
        // GIVEN a rollup that parked twice
        let mut rollup = HourlyRollup::new(h10(), &rollup_config(14, 2));
        rollup.add_idle(Duration::from_secs(30));
        rollup.add_idle(Duration::from_secs(30));
        // WHEN the hour closes
        let h11 = Utc.with_ymd_and_hms(2026, 12, 6, 11, 0, 0).unwrap();
        let closed = rollup
            .close_if_needed(h11, &DequeueStats::default())
            .expect("hour should close");
        // THEN the parked time is reported and the next window starts clean
        assert_eq!(closed.delta.idle_secs, 60.0);
        assert_eq!(rollup.idle, Duration::ZERO);
    }

    #[test]
    fn a_backward_clock_step_does_not_reopen_a_closed_bucket() {
        // GIVEN a rollup that already closed hour 10 and reopened on hour 12
        let mut rollup = HourlyRollup::new(h10(), &rollup_config(14, 2));
        let h12 = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        rollup
            .close_if_needed(h12, &DequeueStats::default())
            .expect("hour 10 should close");
        assert_eq!(rollup.bucket, h12);
        // WHEN the clock steps backward into hour 11 (an NTP correction)
        let stepped_back = Utc.with_ymd_and_hms(2026, 12, 6, 11, 30, 0).unwrap();
        let stats = DequeueStats {
            processed: 4,
            ..DequeueStats::default()
        };
        // THEN nothing closes: the rollup keeps accumulating in hour 12 rather
        // than closing it early and reopening a bucket it has already written
        assert!(rollup.close_if_needed(stepped_back, &stats).is_none());
        assert_eq!(rollup.bucket, h12);
        // AND the work is not lost — the exit force-close still carries it
        let closed = rollup.force_close(&stats);
        assert_eq!(closed.bucket, h12);
        assert_eq!(closed.delta.processed, 4);
    }

    #[test]
    fn force_close_emits_the_current_partial_hour() {
        // GIVEN a rollup standing in hour 10 with work counted and no boundary crossed
        let mut rollup = HourlyRollup::new(h10(), &rollup_config(16, 3));
        let stats = DequeueStats {
            processed: 9,
            not_found: 2,
            ..DequeueStats::default()
        };
        // WHEN the process exits without the clock having moved on
        let closed = rollup.force_close(&stats);
        // THEN the partial hour is emitted rather than lost
        assert_eq!(closed.bucket, h10());
        assert_eq!(closed.delta.processed, 9);
        assert_eq!(closed.delta.not_found, 2);
        assert_eq!(closed.delta.requests_per_min, 16);
        // AND the mark advanced, so a second force-close adds nothing new
        let again = rollup.force_close(&stats);
        assert_eq!(again.delta.processed, 0);
        assert_eq!(again.bucket, h10());
    }
}
