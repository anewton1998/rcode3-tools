//! `geofeed-query` — one-shot: query RDAP for an IP prefix and, when the
//! response advertises an RFC 9877 geofeed, fetch, validate and store it
//! exactly as `nro-dequeue` would for a queued record.
//!
//! The prefix bypasses the durable queue: the same per-item core
//! ([`task_bin::nro_dequeue::process_ip`]) runs with no job id, so the
//! stored rows carry no queue provenance. Commentary:
//! `crates/task-bin/src/README.md#binaries`.

use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use db::results::Registry;
use db::{Db, results};
use icann_rdap_client::http::Client as RdapClient;
use icann_rdap_client::iana::qtype_to_bootstrap_url;
use icann_rdap_client::prelude::{ClientConfig, MemoryBootstrapStore, QueryType, create_client};
use ipnet::IpNet;
use task_bin::cli::DbArgs;
use task_bin::nro_dequeue::{
    DequeueStats, FailureStage, HostRateLimiter, ItemFailure, ItemOutcome, process_ip,
    registry_from_host,
};

/// Default per-request timeout (seconds).
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Sustained per-host rate for the one-shot limiter (generous: a one-shot
/// run never aims to throttle, but the limiter keeps the shared code path
/// identical to the dequeue's).
const ONE_SHOT_RPM: u32 = 600;
/// Burst capacity for the one-shot limiter.
const ONE_SHOT_BURST: u32 = 20;

/// Query RDAP for an IP prefix and process any advertised geofeed.
#[derive(Debug, Parser)]
#[command(name = "geofeed-query", version, about)]
struct Cli {
    /// IP prefix(es) to query — CIDR or bare address (a bare address means
    /// /32 or /128). The RDAP query is issued for the prefix's network
    /// address.
    #[arg(value_parser = parse_prefix)]
    prefixes: Vec<IpNet>,

    /// Registry to store results under. Inferred from the bootstrap-resolved
    /// RDAP host when omitted; required if inference fails.
    #[arg(long, value_parser = parse_registry)]
    registry: Option<Registry>,

    /// Per-request timeout in seconds.
    #[arg(
        long,
        default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(1..=300)
    )]
    timeout_secs: u64,

    /// String appended to the RDAP client user-agent.
    #[arg(long, default_value = "task-bin-geofeed-query")]
    user_agent_suffix: String,

    /// Database connection settings (shared across the task binaries).
    /// This binary requires a database, so `--database-url` / `DATABASE_URL`
    /// must be set.
    #[command(flatten)]
    db_args: DbArgs,
}

/// Parse one positional prefix: a CIDR, or a bare address (which becomes a
/// full-length host prefix — `/32` for v4, `/128` for v6, since `IpNet`
/// itself only accepts the `addr/prefix` form).
fn parse_prefix(s: &str) -> Result<IpNet, String> {
    let s = s.trim();
    if s.contains('/') {
        return s
            .parse::<IpNet>()
            .map_err(|_| format!("not a valid IP prefix (expected CIDR or address): {s:?}"));
    }
    let addr = s
        .parse::<std::net::IpAddr>()
        .map_err(|_| format!("not a valid IP prefix (expected CIDR or address): {s:?}"))?;
    let width = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    IpNet::new(addr, width).map_err(|_| format!("not a valid IP prefix: {s:?}"))
}

/// Parse a `--registry` value into a [`Registry`] with a friendly error.
fn parse_registry(s: &str) -> Result<Registry, String> {
    s.parse::<Registry>()
        .map_err(|_| format!("unknown registry {s:?} (expected arin|ripencc|apnic|lacnic|afrinic)"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("geofeed-query: {err}");
            ExitCode::FAILURE
        }
    }
}

/// The clients and limiter shared across the prefixes of one run.
struct RunClients {
    /// The bootstrapped RDAP client.
    rdap: RdapClient,

    /// The IANA bootstrap store (cached across prefixes).
    store: MemoryBootstrapStore,

    /// Plain HTTP client for geofeed downloads.
    geofeed: reqwest::Client,

    /// Per-host token bucket shared across prefixes (same shape the dequeue
    /// worker uses).
    limiter: HostRateLimiter,
}

async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let db_config = cli
        .db_args
        .to_db_config()
        .ok_or("DATABASE_URL is required (set --database-url or the DATABASE_URL env var)")?;
    let db = Db::connect(&db_config).await?;

    let client_config = ClientConfig::builder()
        .timeout_secs(cli.timeout_secs)
        .user_agent_suffix(cli.user_agent_suffix.clone())
        .build();
    let clients = RunClients {
        rdap: create_client(&client_config)?,
        store: MemoryBootstrapStore::new(),
        geofeed: reqwest::Client::builder()
            .timeout(Duration::from_secs(cli.timeout_secs))
            .build()?,
        limiter: HostRateLimiter::new(ONE_SHOT_RPM, ONE_SHOT_BURST)?,
    };

    let mut stats = DequeueStats::default();
    let mut any_failed = false;
    for prefix in &cli.prefixes {
        match query_one(&db, cli, &clients, *prefix, &mut stats).await {
            Ok(()) => {}
            Err(report) => {
                any_failed = true;
                eprintln!("{prefix}: {report}");
            }
        }
    }

    println!(
        "total: queried={} saved={} geofeeds={} geofeed_rows={} not_found={} failed={}",
        stats.queried,
        stats.saved,
        stats.geofeeds,
        stats.geofeed_rows,
        stats.not_found,
        stats.failed
    );

    if any_failed {
        return Err("one or more prefixes failed".into());
    }
    Ok(())
}

/// Resolve the registry for `addr`: the explicit override, else the RIR
/// inferred from the bootstrap-resolved RDAP host.
async fn resolve_registry(
    cli: &Cli,
    clients: &RunClients,
    addr: IpAddr,
) -> Result<Registry, String> {
    if let Some(registry) = cli.registry {
        return Ok(registry);
    }
    let query = match addr {
        IpAddr::V4(v4) => QueryType::IpV4Addr(v4),
        IpAddr::V6(v6) => QueryType::IpV6Addr(v6),
    };
    let base_url = qtype_to_bootstrap_url(&clients.rdap, &clients.store, &query, |_| {})
        .await
        .map_err(|err| format!("bootstrap resolution failed: {err}"))?;
    let host = reqwest::Url::parse(&base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or(base_url.clone());
    registry_from_host(&host)
        .ok_or_else(|| format!("could not infer registry from RDAP host {host:?}; pass --registry"))
}

/// Query and process one prefix, printing its report. Returns `Err` with the
/// report line when the item failed (so the caller can flip the exit code).
async fn query_one(
    db: &Db,
    cli: &Cli,
    clients: &RunClients,
    prefix: IpNet,
    stats: &mut DequeueStats,
) -> Result<(), String> {
    let addr = prefix.network();
    let delegated = (prefix.network(), prefix.broadcast());
    let registry = resolve_registry(cli, clients, addr).await?;

    // Snapshot the counters this prefix moves, so the report is per-prefix
    // even though `process_ip` tallies into the run-wide stats.
    let before = StatsSnapshot::of(stats);

    match process_ip(
        db,
        addr,
        registry,
        Some(delegated),
        None,
        &clients.rdap,
        &clients.store,
        &clients.geofeed,
        &clients.limiter,
        stats,
    )
    .await
    {
        Ok(ItemOutcome::Stored) => {
            // The read-back is report-only: a failure there must not flip the
            // prefix's exit status, since the store itself succeeded.
            let row = match results::get_rdap_result(db, addr).await {
                Ok(row) => row,
                Err(err) => {
                    println!("{prefix} [{registry}]: stored (read-back failed: {err})");
                    return Ok(());
                }
            };
            println!(
                "{}",
                stored_report(prefix, registry, row.as_ref(), &before, stats)
            );
            Ok(())
        }
        Ok(ItemOutcome::NotFound { url }) => {
            println!("{prefix}: no RDAP object (404 at {url})");
            Ok(())
        }
        Err(failure) => {
            // `process_ip` tallies everything except the failure counters —
            // attribute here exactly as `dequeue_all` does.
            stats.count_failure(failure.stage, failure.permanent);
            // An invalid feed stores the RDAP result (href kept, CSV dropped,
            // rejection recorded) but fails the item, so it never reaches the
            // `Stored` arm — say so before the failure line, because "the
            // result is in the database" is the part an operator needs.
            let invalid = stats
                .geofeeds_invalid
                .saturating_sub(before.geofeeds_invalid);
            if failure.stage == FailureStage::Geofeed && invalid > 0 {
                let error_rows = stats
                    .geofeed_error_rows
                    .saturating_sub(before.geofeed_error_rows);
                println!(
                    "{prefix} [{registry}]: stored — geofeed REJECTED as invalid RFC 8805 ({error_rows} error rows)"
                );
            }
            Err(failure_report(&failure))
        }
    }
}

/// The counters a per-prefix report reads, snapshotted before the item ran.
struct StatsSnapshot {
    /// Stored geofeed entry rows.
    geofeed_rows: usize,

    /// Feeds whose entries hashed unchanged (rewrite skipped).
    geofeed_unchanged: usize,

    /// Feeds that failed RFC 8805 validation.
    geofeeds_invalid: usize,

    /// Persisted geofeed error rows.
    geofeed_error_rows: usize,
}

impl StatsSnapshot {
    /// Snapshot the fields [`stored_report`] diffs.
    fn of(stats: &DequeueStats) -> Self {
        Self {
            geofeed_rows: stats.geofeed_rows,
            geofeed_unchanged: stats.geofeed_unchanged,
            geofeeds_invalid: stats.geofeeds_invalid,
            geofeed_error_rows: stats.geofeed_error_rows,
        }
    }
}

/// Build the report line for a stored result from the read-back row and the
/// per-prefix stats deltas.
/// Build the report line for a stored result from the read-back row and the
/// per-prefix stats deltas.
///
/// The invalid-feed case never reaches this function: `process_ip` stores the
/// RDAP result but returns a permanent failure for a rejected feed, which
/// `query_one` reports on its `Err` arm.
fn stored_report(
    prefix: IpNet,
    registry: Registry,
    row: Option<&results::RdapResult>,
    before: &StatsSnapshot,
    stats: &DequeueStats,
) -> String {
    let rows = stats.geofeed_rows.saturating_sub(before.geofeed_rows);
    let unchanged = stats.geofeed_unchanged > before.geofeed_unchanged;

    let geofeed_part = match row {
        Some(r) => match r.geofeed_href.as_deref() {
            Some(href) => {
                let sig = match (r.geofeed_sig_start, r.geofeed_sig_end) {
                    (Some(s), Some(e)) => format!(", signed {s}–{e}"),
                    _ => String::new(),
                };
                if unchanged {
                    format!("geofeed {href} (unchanged, rewrite skipped{sig})")
                } else {
                    format!("geofeed {href}: {rows} entries stored{sig}")
                }
            }
            None => "no geofeed link in response".to_string(),
        },
        None => "result stored (read-back found no row)".to_string(),
    };
    format!("{prefix} [{registry}]: stored — {geofeed_part}")
}

/// Build the report line for a failed item.
fn failure_report(failure: &ItemFailure) -> String {
    let permanence = if failure.permanent {
        "permanent, not retryable"
    } else {
        "transient"
    };
    format!(
        "FAILED at stage {} ({permanence}): {failure}",
        failure.stage
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_prefix_accepts_cidr_and_bare_addresses() {
        // GIVEN a v4 CIDR, a v6 CIDR, and bare addresses
        // WHEN parsed
        // THEN CIDRs round-trip and bare addresses become host prefixes
        assert_eq!(
            parse_prefix("192.0.2.0/24").expect("v4 cidr"),
            "192.0.2.0/24".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            parse_prefix("2001:db8::/32").expect("v6 cidr"),
            "2001:db8::/32".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            parse_prefix("192.0.2.7").expect("bare v4"),
            "192.0.2.7/32".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            parse_prefix("2001:db8::1").expect("bare v6"),
            "2001:db8::1/128".parse::<IpNet>().unwrap()
        );
    }

    #[test]
    fn parse_prefix_rejects_garbage() {
        // GIVEN non-prefix input
        // THEN each is rejected with a reason
        assert!(parse_prefix("not-a-prefix").is_err());
        assert!(parse_prefix("192.0.2.0/33").is_err());
        assert!(parse_prefix("").is_err());
    }

    #[test]
    fn parse_registry_accepts_the_five_rirs() {
        // GIVEN each registry name
        // WHEN parsed
        for (name, expected) in [
            ("arin", Registry::Arin),
            ("ripencc", Registry::Ripencc),
            ("apnic", Registry::Apnic),
            ("lacnic", Registry::Lacnic),
            ("afrinic", Registry::Afrinic),
        ] {
            assert_eq!(parse_registry(name).expect(name), expected);
        }
    }

    #[test]
    fn parse_registry_rejects_unknown_names() {
        // GIVEN a non-RIR name
        // THEN it is rejected
        assert!(parse_registry("jpiri").is_err());
    }

    #[test]
    fn cli_parses_prefixes_and_optional_registry() {
        // GIVEN two prefixes and no registry override
        // WHEN parsed
        let cli =
            Cli::try_parse_from(["geofeed-query", "192.0.2.0/24", "2001:db8::/32"]).expect("parse");
        // THEN both prefixes are collected and the registry stays unset
        assert_eq!(cli.prefixes.len(), 2);
        assert_eq!(cli.registry, None);
        assert_eq!(cli.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(cli.user_agent_suffix, "task-bin-geofeed-query");
    }

    #[test]
    fn cli_registry_flag_is_applied() {
        // GIVEN an explicit registry
        // WHEN parsed
        let cli = Cli::try_parse_from(["geofeed-query", "--registry", "apnic", "1.0.0.0/24"])
            .expect("parse");
        // THEN it overrides inference
        assert_eq!(cli.registry, Some(Registry::Apnic));
    }

    #[test]
    fn cli_rejects_a_bad_registry_value() {
        // GIVEN an unknown registry name on the flag
        // WHEN parsed
        let err = Cli::try_parse_from(["geofeed-query", "--registry", "nope", "1.0.0.0/24"])
            .expect_err("must fail");
        // THEN clap reports a value validation error
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }
}
