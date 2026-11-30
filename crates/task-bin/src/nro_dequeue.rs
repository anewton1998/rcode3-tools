//! Dequeue pipeline for the `nro-dequeue` support binary.
//!
//! Drains the durable Postgres job queue produced by `nro-enqueue` and, for
//! every IP delegation record, issues an RDAP query through `icann-rdap-client`
//! (resolved via the IANA bootstrap), UPSERTs the JSON response into
//! [`db::results`], and — when the response advertises an RFC 9877 *geofeed*
//! link — downloads that geofeed and stores it alongside.
//!
//! Design notes:
//! - **DB-backed, at-least-once.** Work is claimed with
//!   [`queue::claim_one_per_partition`], which takes a lease and uses
//!   `FOR UPDATE SKIP LOCKED`. A crashed worker's in-flight rows become
//!   reclaimable once their lease lapses, and multiple consumers can run safely.
//! - **AS-number records are discarded.** A record whose type field is
//!   `asn`/`autnum` is not an IP resource, so it is dropped (counted as
//!   `discarded_asn`). Only `ipv4`/`ipv6` records are queried.
//! - **Geofeed lines are classified against the query network.** Each stored
//!   geofeed line records a [`db::geofeed::GeofeedClaim`] describing how its
//!   prefix relates to the IP network of the RDAP query that referenced the
//!   feed (the network object's start–end range, via [`query_network`]):
//!   `contained`, `partially_overclaimed`, `overclaimed`, or `not_applicable`
//!   when there is no comparable network. This surfaces feeds that geolocate
//!   networks the queried resource does not own.
//! - **Per-registry queue + rate limiting.** Each worker drains one
//!   registry-scoped topic (`nro-delegations/<registry>`) with
//!   [`queue::claim_many`], and its in-memory [`HostRateLimiter`] applies a
//!   per-host token bucket (`requests_per_min` sustained rate, `burst`
//!   capacity) keyed on the host — the registry name maps 1:1 to the RDAP host
//!   in practice (the geofeed host is tracked under its own key). Because each
//!   RIR has its own worker and its own limiter, one slow or heavily-limited
//!   registry never throttles the others.
//! - **Dry-run restores the queue.** It claims (to exercise scheduling), counts,
//!   and then releases every claimed row back to `pending` with its `attempts`
//!   restored — no network, no stores.
//! - **Errors are per-item.** A failed query/store is logged and counted as
//!   `failed` and the row is retried with backoff until `max_attempts`; the run
//!   continues so a long drain is not aborted by one bad record.
//! - **Serve mode + graceful shutdown.** With `idle_poll` set, an empty round
//!   sleeps for the poll interval and re-checks instead of exiting, so the worker
//!   stays resident. A [`Shutdown`] flag (driven by SIGTERM/Ctrl-C in the
//!   binary) is observed at safe points: the loop stops claiming new rounds,
//!   releases every claimed-but-unstarted row back to `pending`, and lets the
//!   one in-flight item finish before returning.
//! - **Idle reporting.** When `config.run_id` names a `task_runs` row, the loop
//!   heartbeats that row each round — `idle` after an empty claim, `running`
//!   after a productive one — so `nro-enqueue` can gate itself on the worker
//!   having drained (see [`crate::taskrun`] and [`db::task_runs::latest_run_idle`]).
//!   A heartbeat failure is logged and never aborts the run.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::time::Duration;

use db::{Db, geofeed, queue, results, results::Registry, task_runs};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use icann_rdap_client::http::Client as RdapClient;
use icann_rdap_client::prelude::{MemoryBootstrapStore, QueryType, rdap_bootstrapped_request};
use icann_rdap_common::prelude::RdapResponse;
use thiserror::Error;

use crate::geofeed::{GeofeedReport, same_family_ordered, validate_geofeed};
use crate::nro::should_skip_line;
use crate::shutdown::Shutdown;

/// The RFC 9877 link relation type that marks a geofeed link.
const GEOFEED_REL: &str = "geofeed";

/// Errors that abort the whole dequeue run (as opposed to per-item failures,
/// which are logged, counted and retried).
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
    /// Persisted lines whose prefix is wholly inside the query network.
    pub geofeed_contained: usize,
    /// Persisted lines whose prefix overlaps the query network but spills out.
    pub geofeed_partially_overclaimed: usize,
    /// Persisted lines whose prefix is wholly outside the query network.
    pub geofeed_overclaimed: usize,
    /// Persisted lines with no comparable query network (not an ip-network query).
    pub geofeed_not_applicable: usize,
    /// Downloaded geofeed files that failed RFC 8805 validation (not stored).
    pub geofeeds_invalid: usize,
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
    /// AS-number (`asn`/`autnum`) records discarded.
    pub discarded_asn: usize,
    /// Serial / summary / iana records skipped.
    pub skipped: usize,
    /// Items that failed at the query/store stage.
    pub failed: usize,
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
        self.geofeed_contained += o.geofeed_contained;
        self.geofeed_partially_overclaimed += o.geofeed_partially_overclaimed;
        self.geofeed_overclaimed += o.geofeed_overclaimed;
        self.geofeed_not_applicable += o.geofeed_not_applicable;
        self.geofeeds_invalid += o.geofeeds_invalid;
        self.geofeeds_signed += o.geofeeds_signed;
        self.sig_contained += o.sig_contained;
        self.sig_partially_overclaimed += o.sig_partially_overclaimed;
        self.sig_overclaimed += o.sig_overclaimed;
        self.sig_not_applicable += o.sig_not_applicable;
        self.discarded_asn += o.discarded_asn;
        self.skipped += o.skipped;
        self.failed += o.failed;
    }
}

/// What a queued line resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemKind {
    /// Not a queryable IP record (serial / summary / iana / malformed).
    Skip,
    /// An AS-number record — discarded, never queried.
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

/// Errors from building a [`HostRateLimiter`] with an impossible rate/burst
/// combination, or from parsing a `--rate-limit` / `NRO_RATE_LIMITS` entry.
#[derive(Debug, Error)]
pub enum RateLimitError {
    /// `requests_per_min` was zero.
    #[error("requests_per_min must be at least 1")]
    ZeroRate,
    /// `burst` was zero.
    #[error("burst must be at least 1")]
    ZeroBurst,
    /// A `--rate-limit` / `NRO_RATE_LIMITS` entry was malformed.
    #[error("invalid rate-limit entry {entry:?}: {reason}")]
    BadEntry { entry: String, reason: String },
    /// A global rate-limit env var (`NRO_REQUESTS_PER_MIN` / `NRO_BURST`) was
    /// not a valid integer or was out of range.
    #[error("invalid {key} value {value:?}: {reason}")]
    BadValue {
        key: String,
        value: String,
        reason: String,
    },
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
    ///
    /// # Errors
    ///
    /// Returns [`RateLimitError`] if the rate or burst is zero.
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

/// Inclusive bounds for the rate / burst knobs (mirror the CLI ranges).
const RPM_RANGE: (u32, u32) = (1, 600);
/// Inclusive bounds for the burst knob.
const BURST_RANGE: (u32, u32) = (1, 100);

/// Parse one `REG=RPM[/BURST]` entry into a registry + override.
///
/// # Errors
///
/// [`RateLimitError::BadEntry`] if the entry has no `=`, an unknown registry, a
/// non-integer rate/burst, or a value outside the allowed range.
pub fn parse_rate_limit_entry(
    entry: &str,
) -> Result<(Registry, RateLimitOverride), RateLimitError> {
    let (reg_str, val_str) = entry
        .split_once('=')
        .ok_or_else(|| bad_entry(entry, "expected REG=RPM[/BURST]"))?;
    let registry = reg_str.trim().parse::<Registry>().map_err(|_| {
        bad_entry(
            entry,
            "unknown registry (expected arin|ripencc|apnic|lacnic|afrinic)",
        )
    })?;
    let (rpm_str, burst_str) = match val_str.split_once('/') {
        Some((r, b)) => (r, Some(b)),
        None => (val_str, None),
    };
    let requests_per_min =
        parse_bounded(rpm_str, RPM_RANGE).map_err(|reason| bad_entry(entry, reason))?;
    let burst = burst_str
        .map(|b| parse_bounded(b, BURST_RANGE).map_err(|reason| bad_entry(entry, reason)))
        .transpose()?;
    Ok((
        registry,
        RateLimitOverride {
            requests_per_min,
            burst,
        },
    ))
}

/// Resolve the global default and the per-registry override map from CLI values
/// and an injected env lookup.
///
/// - **Global rate**: `cli_global_rpm`/`cli_global_burst` if present, else
///   `NRO_REQUESTS_PER_MIN`/`NRO_BURST`, else the built-in `default`.
/// - **Per-registry**: entries from `NRO_RATE_LIMITS` (comma-separated), then
///   overridden by the matching `cli_entries` (`--rate-limit`) for the same
///   registry, so CLI wins over env per registry.
///
/// The env lookup is injected (not `std::env::var`) so the resolution is pure
/// and unit-testable without mutating the process environment.
///
/// # Errors
///
/// [`RateLimitError::BadValue`] for a bad global env value, or
/// [`RateLimitError::BadEntry`] for a malformed per-registry entry.
pub fn resolve_rate_limits<F: Fn(&str) -> Option<String>>(
    cli_global_rpm: Option<u32>,
    cli_global_burst: Option<u32>,
    cli_entries: &[String],
    default: RateLimitSpec,
    env: F,
) -> Result<(RateLimitSpec, HashMap<Registry, RateLimitOverride>), RateLimitError> {
    let global = RateLimitSpec {
        requests_per_min: match cli_global_rpm {
            Some(v) => v,
            None => env_u32(
                &env,
                "NRO_REQUESTS_PER_MIN",
                default.requests_per_min,
                RPM_RANGE,
            )?,
        },
        burst: match cli_global_burst {
            Some(v) => v,
            None => env_u32(&env, "NRO_BURST", default.burst, BURST_RANGE)?,
        },
    };

    let mut map: HashMap<Registry, RateLimitOverride> = HashMap::new();
    // Env entries first, so a CLI entry for the same registry overrides it.
    if let Some(raw) = env_present(&env, "NRO_RATE_LIMITS") {
        for part in raw.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (reg, ov) = parse_rate_limit_entry(part)?;
            map.insert(reg, ov);
        }
    }
    for entry in cli_entries {
        let (reg, ov) = parse_rate_limit_entry(entry)?;
        map.insert(reg, ov);
    }
    Ok((global, map))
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

/// A trimmed, non-empty env value, or `None` (whitespace counts as unset).
fn env_present<F: Fn(&str) -> Option<String>>(env: &F, key: &str) -> Option<String> {
    env(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Read a bounded u32 from the env, falling back to `default` when unset.
fn env_u32<F: Fn(&str) -> Option<String>>(
    env: &F,
    key: &str,
    default: u32,
    range: (u32, u32),
) -> Result<u32, RateLimitError> {
    match env_present(env, key) {
        Some(raw) => parse_bounded(&raw, range).map_err(|reason| RateLimitError::BadValue {
            key: key.into(),
            value: raw,
            reason,
        }),
        None => Ok(default),
    }
}

/// Parse a u32 and check it lies within `range`, returning a reason string on
/// failure so callers can wrap it in their own error variant.
fn parse_bounded(raw: &str, range: (u32, u32)) -> Result<u32, String> {
    let v: u32 = raw
        .trim()
        .parse()
        .map_err(|_| format!("not a valid integer: {raw:?}"))?;
    if v < range.0 || v > range.1 {
        return Err(format!("out of range {}..={}: {v}", range.0, range.1));
    }
    Ok(v)
}

/// Build a [`RateLimitError::BadEntry`] with the offending entry attached.
fn bad_entry(entry: &str, reason: impl Into<String>) -> RateLimitError {
    RateLimitError::BadEntry {
        entry: entry.to_string(),
        reason: reason.into(),
    }
}

/// Tunables for a dequeue run.
pub struct DequeueConfig {
    /// Sustained queries per host per minute (token-bucket refill rate).
    ///
    /// This is the **resolved** value for the worker's registry (see
    /// [`resolve_rate_limits`] / [`effective_for`]), not a raw CLI flag.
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
}

/// Drain one per-registry `topic` and process every IP record.
///
/// See the module docs for the claim / rate-limiting / dry-run model. When
/// `config.idle_poll` is `Some`, an empty round sleeps for that interval and
/// re-checks instead of returning, so the call runs until `shutdown` fires.
///
/// On shutdown the loop stops claiming new rounds, releases every
/// claimed-but-unstarted row back to `pending`, and lets the single in-flight
/// item finish before returning — so no row is left stuck `running`.
///
/// # Errors
///
/// Returns [`DequeueError::Db`] if a queue read/claim/mark fails, or
/// [`DequeueError::RateLimit`] if the limiter tunables are zero. Per-item
/// RDAP or store failures do **not** abort the run; they are logged, counted
/// in [`DequeueStats::failed`] and retried with backoff.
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

    // The claim loop runs inside an async block so that, whatever way it exits
    // (drained, `--max-items`, graceful shutdown, or a DB error via `?`), the
    // trailing release of unfinished rows always runs before we return.
    let loop_result: Result<(), DequeueError> = async {
        loop {
            // Graceful shutdown: stop claiming new rounds as soon as it is asked.
            if shutdown.is_triggered() {
                break;
            }

            let jobs = queue::claim_many(db, topic, config.claim_batch, config.lease).await?;
            if jobs.is_empty() {
                // Report the empty round before parking, so an observer sees
                // `idle` during the poll sleep rather than a stale `running`.
                heartbeat(db, config, task_runs::TaskRunStatus::Idle).await;
                match config.idle_poll {
                    // Serve mode: idle one poll interval, but wake the instant
                    // shutdown is requested; the loop-top check then breaks out.
                    Some(poll) if !shutdown.is_triggered() => {
                        tokio::select! {
                            _ = tokio::time::sleep(poll) => {}
                            _ = shutdown.wait() => {}
                        }
                        continue;
                    }
                    // One-shot mode, or shutdown already requested: drain is done.
                    _ => break,
                }
            }
            // A productive round: re-assert `running` (we may have been `idle`
            // on the previous round) so the worker never looks idle while it
            // still has work in hand.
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
                        }
                        // Finish the current item: past the cancellable waits we let
                        // the (network-bounded) query + store run to completion,
                        // then the loop-top check breaks out.
                        match process_item(
                            db,
                            job.id,
                            addr,
                            registry,
                            client,
                            store,
                            geofeed_client,
                            &limiter,
                            &mut stats,
                        )
                        .await
                        {
                            Ok(()) => queue::mark_done(db, job.id).await?,
                            Err(err) => {
                                stats.failed += 1;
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
                                            error = %err,
                                            "item failed, will retry"
                                        );
                                    }
                                    queue::JobOutcome::Failed => {
                                        tracing::error!(
                                            %registry,
                                            error = %err,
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

/// Query RDAP for one IP record, store the response, and fetch any geofeed.
#[allow(clippy::too_many_arguments)]
async fn process_item(
    db: &Db,
    job_id: i64,
    addr: IpAddr,
    registry: Registry,
    client: &RdapClient,
    store: &MemoryBootstrapStore,
    geofeed_client: &reqwest::Client,
    limiter: &HostRateLimiter,
    stats: &mut DequeueStats,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let query = match addr {
        IpAddr::V4(v4) => QueryType::IpV4Addr(v4),
        IpAddr::V6(v6) => QueryType::IpV6Addr(v6),
    };

    let response = rdap_bootstrapped_request(&query, client, store, |_| {}).await?;
    stats.queried += 1;

    // Fall back to an address-keyed pseudo-URL if the client did not record the
    // request URI, so the stored row stays attributable to the address.
    let url = response
        .http_data
        .request_uri
        .clone()
        .unwrap_or_else(|| format!("unknown/{addr}"));
    let json = serde_json::to_string(&response.rdap)?;

    let href = geofeed_href(&response.rdap);
    // The IP network of this RDAP query (its start–end range), used to classify
    // each geofeed line. `None` (non-network / undeterminable) makes every line
    // `NotApplicable`.
    let qnet = query_network(&response.rdap);
    let mut csv: Option<Vec<u8>> = None;
    let mut entries: Vec<geofeed::NewGeofeedEntry> = Vec::new();
    let mut signature: Option<results::NewGeofeedSignature> = None;
    if let Some(href) = href.as_deref() {
        limiter.wait_for(host_of(href)).await;
        let resp = geofeed_client.get(href).send().await?;
        // A non-success status means we could not fetch the feed at all (a 404,
        // a 5xx outage, a redirect loop, …). That is a transient fetch failure,
        // not a format verdict, so surface it as an error and let the job retry
        // rather than mis-classifying a broken host as a permanently-bad feed.
        if !resp.status().is_success() {
            return Err(format!("geofeed {href}: HTTP {}", resp.status()).into());
        }
        let bytes = resp.bytes().await?;
        // Validate the download against RFC 8805 before storing it. Field-level
        // failures are logged regardless of the file-level outcome; a file with
        // no valid entries (or non-UTF-8 bytes) is rejected and its CSV is
        // dropped — but the advertised `href` is kept and the job is not
        // retried (an invalid feed is a permanent condition, not transient).
        match validate_geofeed(&bytes) {
            Ok(mut report) => {
                log_geofeed_failures(href, addr, &report);
                if report.is_geofeed() {
                    stats.geofeeds += 1;
                    csv = Some(bytes.to_vec());
                    // Take the file-level signature before consuming
                    // `report.entries` (which moves out of `report`). Its range
                    // classifies each line's `sig_claim`; the blob is stored on
                    // the result row.
                    let sig = report.signature.take();
                    let sig_range = sig.as_ref().map(|s| (s.start, s.end));
                    if let Some(s) = sig {
                        stats.geofeeds_signed += 1;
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
                        let claim = geofeed::classify_prefix(e.prefix, qnet);
                        tally_claim(stats, claim, false);
                        let sig_claim = geofeed::classify_prefix(e.prefix, sig_range);
                        tally_claim(stats, sig_claim, true);
                        entries.push(geofeed::NewGeofeedEntry {
                            prefix: e.prefix,
                            claim,
                            sig_claim,
                            alpha2code: non_empty(e.alpha2code),
                            region: non_empty(e.region),
                            city: non_empty(e.city),
                            postal_code: non_empty(e.postal_code),
                            line_number: e.line as i64,
                        });
                    }
                } else {
                    tracing::warn!(
                        %href, %addr,
                        "downloaded geofeed has no valid RFC 8805 entries, not stored"
                    );
                    stats.geofeeds_invalid += 1;
                }
            }
            Err(err) => {
                tracing::warn!(%href, %addr, reason = %err, "downloaded geofeed is not RFC 8805, not stored");
                stats.geofeeds_invalid += 1;
            }
        }
    }

    // Store the result and refresh its geofeed entries atomically. The entry
    // replace runs even when `entries` is empty, so a feed that is absent or has
    // become invalid clears any rows left by an earlier run. The result row is
    // written first because `geofeed_entries` has a foreign key to it.
    let mut tx = db.pool().begin().await?;
    results::upsert_rdap_result_tx(
        &mut tx,
        addr,
        registry,
        Some(job_id),
        Some(&url),
        &json,
        href.as_deref(),
        csv.as_deref(),
        signature.as_ref(),
    )
    .await?;
    let inserted = geofeed::replace_entries(&mut tx, addr, &entries).await?;
    tx.commit().await?;
    stats.saved += 1;
    stats.geofeed_rows += usize::try_from(inserted).unwrap_or(usize::MAX);
    tracing::info!(%url, %addr, "rdap result stored");
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use governor::clock::FakeRelativeClock;
    use governor::middleware::NoOpMiddleware;
    use governor::nanos::Nanos;
    use governor::state::keyed::DashMapStateStore;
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

    /// A pure, in-memory env lookup so the rate-resolution tests never touch the
    /// real process environment.
    fn lookup<'a>(pairs: &[(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |key: &str| map.get(key).map(|v| (*v).to_string())
    }

    const DEFAULT: RateLimitSpec = RateLimitSpec {
        requests_per_min: 6,
        burst: 1,
    };

    #[test]
    fn parse_rate_limit_entry_parses_rate_only() {
        // GIVEN an entry with just a rate
        // WHEN parsed
        let (reg, ov) = parse_rate_limit_entry("arin=10").expect("parse");
        // THEN the registry and rate are set and the burst is absent
        assert_eq!(reg, Registry::Arin);
        assert_eq!(ov.requests_per_min, 10);
        assert_eq!(ov.burst, None);
    }

    #[test]
    fn parse_rate_limit_entry_parses_rate_and_burst() {
        // GIVEN an entry with a rate and a burst
        // WHEN parsed
        let (reg, ov) = parse_rate_limit_entry("apnic=20/5").expect("parse");
        // THEN both are captured
        assert_eq!(reg, Registry::Apnic);
        assert_eq!(ov.requests_per_min, 20);
        assert_eq!(ov.burst, Some(5));
    }

    #[test]
    fn parse_rate_limit_entry_rejects_bad_input() {
        // GIVEN malformed / out-of-range entries
        // THEN each is rejected
        assert!(parse_rate_limit_entry("arin").is_err()); // no '='
        assert!(parse_rate_limit_entry("nope=10").is_err()); // unknown registry
        assert!(parse_rate_limit_entry("arin=abc").is_err()); // non-integer rate
        assert!(parse_rate_limit_entry("arin=0").is_err()); // rate below min
        assert!(parse_rate_limit_entry("arin=700").is_err()); // rate above max
        assert!(parse_rate_limit_entry("arin=10/0").is_err()); // burst below min
    }

    #[test]
    fn resolve_rate_limits_cli_global_beats_env() {
        // GIVEN a CLI global and a conflicting env global
        let env = lookup(&[("NRO_REQUESTS_PER_MIN", "3"), ("NRO_BURST", "2")]);
        // WHEN resolved with CLI values present
        let (global, map) =
            resolve_rate_limits(Some(9), Some(4), &[], DEFAULT, env).expect("resolve");
        // THEN CLI wins for the global and there are no per-registry overrides
        assert_eq!(
            global,
            RateLimitSpec {
                requests_per_min: 9,
                burst: 4
            }
        );
        assert!(map.is_empty());
    }

    #[test]
    fn resolve_rate_limits_global_falls_back_to_env_then_default() {
        // GIVEN only `NRO_REQUESTS_PER_MIN` set in env (no CLI global, no NRO_BURST)
        let env = lookup(&[("NRO_REQUESTS_PER_MIN", "3")]);
        // WHEN resolved with no CLI global
        let (global, _) = resolve_rate_limits(None, None, &[], DEFAULT, env).expect("resolve");
        // THEN the rate comes from env and the burst from the built-in default
        assert_eq!(
            global,
            RateLimitSpec {
                requests_per_min: 3,
                burst: 1
            }
        );
    }

    #[test]
    fn resolve_rate_limits_cli_entry_overrides_env_per_registry() {
        // GIVEN the same registry set in both env and CLI
        let env = lookup(&[("NRO_RATE_LIMITS", "arin=3/2,apnic=8")]);
        let cli = vec!["arin=99".to_string()];
        // WHEN resolved
        let (_, map) = resolve_rate_limits(None, None, &cli, DEFAULT, env).expect("resolve");
        // THEN arin comes from the CLI entry, apnic from the env entry
        assert_eq!(
            map[&Registry::Arin],
            RateLimitOverride {
                requests_per_min: 99,
                burst: None
            }
        );
        assert_eq!(
            map[&Registry::Apnic],
            RateLimitOverride {
                requests_per_min: 8,
                burst: None
            }
        );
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
}
