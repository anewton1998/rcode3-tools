//! `nro-dequeue` — persistent worker set: drain the per-registry NRO queues
//! and query RDAP, storing results and geofeeds. One process, one worker
//! per RIR.
//!
//! Commentary: `crates/task-bin/src/README.md#binaries`.

// The `stats_detail` `json!` object is large; its macro expansion needs more
// recursion than the default limit allows.
#![recursion_limit = "256"]

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use db::{
    Db,
    results::{Registry, all_registries},
    task_runs,
};
use icann_rdap_client::http::Client as RdapClient;
use icann_rdap_client::iana::qtype_to_bootstrap_url;
use icann_rdap_client::prelude::{ClientConfig, MemoryBootstrapStore, QueryType, create_client};
use task_bin::cli::{DbArgs, parse_bounded, parse_ratio};
use task_bin::nro_dequeue::{
    DequeueConfig, DequeueStats, MetricsConfig, RateLimitOverride, RateLimitSpec, dequeue_all,
    effective_for,
};
use task_bin::nro_queue::{dequeue_task_for, topic_for};
use task_bin::shutdown::{Shutdown, wait_for_termination};
use task_bin::stale;
use task_bin::taskrun;

/// Default sustained rate (requests per minute) to the same server.
const DEFAULT_REQUESTS_PER_MIN: u32 = 6;
/// Default token-bucket burst capacity per server.
const DEFAULT_BURST: u32 = 1;
/// Default per-request timeout (seconds).
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Default lease (seconds) a claimed job is held before it becomes reclaimable.
const DEFAULT_LEASE_SECS: u64 = 300;
/// Default attempts allowed before a failing job goes terminal.
const DEFAULT_MAX_ATTEMPTS: i32 = 3;
/// Default backoff (seconds) before a failed job is re-claimable.
const DEFAULT_RETRY_BACKOFF_SECS: u64 = 60;
/// Default number of jobs claimed per round per registry.
const DEFAULT_CLAIM_BATCH: i64 = 50;
/// Default idle poll interval (seconds) when a queue is empty in serve mode.
const DEFAULT_IDLE_POLL_SECS: u64 = 30;
/// Inclusive bounds for the rate knob (CLI policy, enforced on flags and env).
const RPM_RANGE: (u32, u32) = (1, 600);
/// Inclusive bounds for the burst knob (CLI policy).
const BURST_RANGE: (u32, u32) = (1, 100);
/// Default hourly-metrics retention (days): a week of drain-rate history,
/// which is long enough to see a full refresh cycle and small enough that the
/// table stays under a thousand rows.
const DEFAULT_METRICS_KEEP_DAYS: u64 = 7;
/// Upper bound on the hourly-metrics retention window (10 years), so a typo
/// cannot mean "keep forever".
const MAX_METRICS_KEEP_DAYS: u64 = 3_650;

/// Dequeue the per-registry NRO queues and query RDAP for each IP record.
#[derive(Debug, Parser)]
#[command(name = "nro-dequeue", version, about)]
struct Cli {
    /// Registry to serve (repeatable). Defaults to all five RIRs when omitted.
    #[arg(long, value_parser = parse_registry)]
    registry: Vec<Registry>,

    /// Per-registry rate override: `REG=RPM[/BURST]` (repeatable, and
    /// comma-separated within one flag), e.g. `--rate-limit arin=10/2` or
    /// `--rate-limit arin=10/2,apnic=4`. Overrides the global rate for that
    /// registry; an omitted `BURST` keeps the global burst.
    /// Env: `NRO_RATE_LIMITS`, comma-separated — ignored when any
    /// `--rate-limit` flag is given (clap's env precedence).
    #[arg(
        long,
        env = "NRO_RATE_LIMITS",
        value_delimiter = ',',
        value_parser = parse_rate_limit_entry
    )]
    rate_limit: Vec<(Registry, RateLimitOverride)>,

    /// Global sustained rate (requests per minute) to the same server.
    /// Overridden per registry by `--rate-limit`. Env: `NRO_REQUESTS_PER_MIN`.
    #[arg(
        long,
        env = "NRO_REQUESTS_PER_MIN",
        default_value_t = DEFAULT_REQUESTS_PER_MIN,
        value_parser = parse_rpm
    )]
    requests_per_min: u32,

    /// Global token-bucket burst capacity per server. Overridden per registry by
    /// `--rate-limit`. Env: `NRO_BURST`.
    #[arg(
        long,
        env = "NRO_BURST",
        default_value_t = DEFAULT_BURST,
        value_parser = parse_burst
    )]
    burst: u32,

    /// Per-request timeout in seconds.
    #[arg(
        long,
        default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(1..=300)
    )]
    timeout_secs: u64,

    /// Lease (seconds) a claimed job is held before it becomes reclaimable.
    #[arg(
        long,
        default_value_t = DEFAULT_LEASE_SECS,
        value_parser = clap::value_parser!(u64).range(1..=86_400)
    )]
    lease_secs: u64,

    /// Attempts allowed before a failing job is marked terminal `failed`.
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_ATTEMPTS,
        value_parser = clap::value_parser!(i32).range(1..=100)
    )]
    max_attempts: i32,

    /// Backoff (seconds) before a failed job is re-claimable.
    #[arg(
        long,
        default_value_t = DEFAULT_RETRY_BACKOFF_SECS,
        value_parser = clap::value_parser!(u64).range(1..=86_400)
    )]
    retry_backoff_secs: u64,

    /// Jobs claimed per round per registry.
    #[arg(
        long,
        default_value_t = DEFAULT_CLAIM_BATCH,
        value_parser = clap::value_parser!(i64).range(1..=10_000)
    )]
    claim_batch: i64,

    /// String appended to the RDAP client user-agent.
    #[arg(long, default_value = "task-bin-nro-dequeue")]
    user_agent_suffix: String,

    /// Resolve and schedule only — make no network calls and store no results;
    /// claimed jobs are released back to the queue.
    #[arg(long)]
    dry_run: bool,

    /// Stop each worker after this many IP records (caps a run for testing; the
    /// rest of the queue is left pending). Defaults to draining the whole queue.
    #[arg(long, value_parser = clap::value_parser!(usize))]
    max_items: Option<usize>,

    /// Idle poll interval (seconds) when a queue is empty in serve mode; a worker
    /// sleeps this long between claim rounds, waking early on SIGTERM.
    /// Ignored with --once.
    #[arg(
        long,
        default_value_t = DEFAULT_IDLE_POLL_SECS,
        value_parser = clap::value_parser!(u64).range(1..=3_600)
    )]
    idle_poll_secs: u64,

    /// Drain the queues and exit when empty instead of running as persistent
    /// workers that idle until SIGTERM.
    #[arg(long)]
    once: bool,

    /// Days of each worker's own completed/failed run history to keep; older
    /// terminal runs are pruned at startup. Live runs are never touched.
    #[arg(long, default_value_t = taskrun::DEFAULT_KEEP_DAYS, value_parser = clap::value_parser!(u64).range(1..))]
    keep_days: u64,

    /// Sweep this worker's registry for stale `rdap_results` each time its
    /// queue drains (a productive round followed by an empty one);
    /// `geofeed_entries` follow by cascade. Set false to disable the
    /// drain-edge sweep.
    /// Env: `NRO_STALE_SWEEP` (`true`/`false`).
    #[arg(
        long,
        env = "NRO_STALE_SWEEP",
        default_value_t = true,
        action = clap::ArgAction::Set,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    stale_sweep: bool,

    /// Result rows deleted per batch by the drain-edge stale sweep.
    /// Env: `NRO_STALE_SWEEP_BATCH_SIZE` (1..=100000).
    #[arg(
        long,
        env = "NRO_STALE_SWEEP_BATCH_SIZE",
        default_value_t = stale::DEFAULT_BATCH_SIZE,
        value_parser = parse_stale_sweep_batch_size
    )]
    stale_sweep_batch_size: u64,

    /// Max share of a registry's stored results the drain-edge sweep may
    /// delete in one pass (0.0..=1.0); a bigger share reads as a truncated
    /// delegation load and the sweep stands down instead.
    /// Env: `NRO_STALE_SWEEP_MAX_DELETE_RATIO`.
    #[arg(
        long,
        env = "NRO_STALE_SWEEP_MAX_DELETE_RATIO",
        default_value_t = stale::DEFAULT_MAX_DELETE_RATIO,
        value_parser = parse_stale_sweep_max_delete_ratio
    )]
    stale_sweep_max_delete_ratio: f64,

    /// Record hourly dequeue-rate measurements into `dequeue_hourly_metrics`
    /// (one additive row per UTC hour per registry: counters, busy vs idle
    /// seconds, and the rate configured at the time). Set false to stop
    /// writing them.
    /// Env: `NRO_METRICS_ENABLED` (`true`/`false`).
    #[arg(
        long,
        env = "NRO_METRICS_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    metrics_enabled: bool,

    /// Days of hourly dequeue-rate rows to keep for each registry; a worker
    /// prunes its own registry's expired hours as each hour closes.
    /// Env: `NRO_METRICS_KEEP_DAYS` (1..=3650).
    #[arg(
        long,
        env = "NRO_METRICS_KEEP_DAYS",
        default_value_t = DEFAULT_METRICS_KEEP_DAYS,
        value_parser = parse_metrics_keep_days
    )]
    metrics_keep_days: u64,

    /// Database connection settings (shared across the task binaries).
    /// This binary requires a database, so `--database-url` / `DATABASE_URL`
    /// must be set.
    #[command(flatten)]
    db_args: DbArgs,
}

/// Parse a `--registry` value into a [`Registry`] with a friendly error.
fn parse_registry(s: &str) -> Result<Registry, String> {
    s.parse::<Registry>()
        .map_err(|_| format!("unknown registry {s:?} (expected arin|ripencc|apnic|lacnic|afrinic)"))
}

/// clap value parser for `--stale-sweep-batch-size` /
/// `NRO_STALE_SWEEP_BATCH_SIZE`.
fn parse_stale_sweep_batch_size(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(100_000))
}

/// clap value parser for `--stale-sweep-max-delete-ratio` /
/// `NRO_STALE_SWEEP_MAX_DELETE_RATIO`.
fn parse_stale_sweep_max_delete_ratio(raw: &str) -> Result<f64, String> {
    parse_ratio(raw)
}

/// clap value parser for `--metrics-keep-days` / `NRO_METRICS_KEEP_DAYS`.
fn parse_metrics_keep_days(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(MAX_METRICS_KEEP_DAYS))
}

/// clap value parser for the global rate: trims, parses, and bounds-checks, so
/// padded env values (`NRO_REQUESTS_PER_MIN=" 6 "`) behave like CLI values.
fn parse_rpm(s: &str) -> Result<u32, String> {
    parse_bounded_u32(s, RPM_RANGE)
}

/// clap value parser for the global burst (see [`parse_rpm`]).
fn parse_burst(s: &str) -> Result<u32, String> {
    parse_bounded_u32(s, BURST_RANGE)
}

/// Parse a u32 and check it lies within `range`, returning a reason string on
/// failure (clap renders it into its own error, already naming the offending
/// value).
///
/// Surrounding whitespace is trimmed, so padded env values (`" 6 "`) behave
/// like CLI values — but an *empty* (or whitespace-only) value is an explicit
/// error, never a silent fallback to a default: a blank `NRO_REQUESTS_PER_MIN=`
/// is a configuration mistake and must surface as one.
fn parse_bounded_u32(raw: &str, range: (u32, u32)) -> Result<u32, String> {
    if raw.trim().is_empty() {
        return Err("empty value (unset the variable or provide a number)".into());
    }
    let v: u32 = raw
        .trim()
        .parse()
        .map_err(|_| format!("not a valid integer: {raw:?}"))?;
    if v < range.0 || v > range.1 {
        return Err(format!("out of range {}..={}: {v}", range.0, range.1));
    }
    Ok(v)
}

/// clap value parser for one `--rate-limit` / `NRO_RATE_LIMITS` entry:
/// `REG=RPM[/BURST]`.
///
/// Entry validation lives in the CLI (not the library) so the dequeue pipeline
/// only ever sees parsed values, and a malformed entry — including a blank one
/// from an env file — fails at clap parse time with the same exit code as a
/// bad scalar. Clap's error already quotes the offending value, so the reason
/// strings here don't repeat it.
fn parse_rate_limit_entry(s: &str) -> Result<(Registry, RateLimitOverride), String> {
    if s.trim().is_empty() {
        return Err("empty entry (blank line or trailing comma)".into());
    }
    let (reg_str, val_str) = s
        .split_once('=')
        .ok_or_else(|| "expected REG=RPM[/BURST]".to_string())?;
    let registry = reg_str
        .trim()
        .parse::<Registry>()
        .map_err(|_| "unknown registry (expected arin|ripencc|apnic|lacnic|afrinic)".to_string())?;
    let (rpm_str, burst_str) = match val_str.split_once('/') {
        Some((r, b)) => (r, Some(b)),
        None => (val_str, None),
    };
    let requests_per_min = parse_bounded_u32(rpm_str, RPM_RANGE)?;
    let burst = burst_str
        .map(|b| parse_bounded_u32(b, BURST_RANGE))
        .transpose()?;
    Ok((
        registry,
        RateLimitOverride {
            requests_per_min,
            burst,
        },
    ))
}

/// Build the per-registry override map from parsed entries (last-wins on
/// duplicate registries).
fn rate_override_map(
    entries: &[(Registry, RateLimitOverride)],
) -> HashMap<Registry, RateLimitOverride> {
    entries.iter().copied().collect()
}

/// Global knobs shared by every worker (everything except the per-registry
/// topic, task name, rate and run row). All fields are `Copy`, so each worker
/// gets its own.
#[derive(Clone, Copy)]
struct WorkerGlobals {
    lease: Duration,
    max_attempts: i32,
    retry_backoff: Duration,
    claim_batch: i64,
    dry_run: bool,
    max_items: Option<usize>,
    idle_poll: Option<Duration>,
    stale_sweep: bool,
    stale_sweep_batch_size: u64,
    stale_sweep_max_delete_ratio: f64,
    metrics_enabled: bool,
    metrics_keep_days: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    // Load `.env` before anything reads the environment, so env-file values
    // reach clap's `env` feature. Best-effort: a missing `.env` is normal in
    // production, where real env vars are injected instead. dotenvy never
    // overrides already-set vars, so precedence stays
    // CLI flag → real env → `.env` file → built-in default.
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
            eprintln!("nro-dequeue: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Wire up the shared clients + database, fan out one worker per registry, and
/// run until every worker returns (drained, `--once`/`--max-items`, or shutdown).
async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    // Register the termination handler first so a SIGTERM/Ctrl-C that arrives
    // during startup is not missed; it flips the shared flag every worker
    // observes to shut down gracefully.
    let shutdown = Arc::new(Shutdown::new());
    let signal_task = {
        let shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            if let Err(err) = wait_for_termination(&shutdown).await {
                tracing::warn!(%err, "could not install termination signal handler");
            }
        })
    };

    // Registries to serve: the `--registry` subset, else all five.
    let registries: Vec<Registry> = if cli.registry.is_empty() {
        all_registries()
    } else {
        cli.registry.clone()
    };

    // The global rate and the per-registry overrides: clap has already applied
    // CLI > env > default precedence and validated every entry (its `env`
    // feature + value parsers), so the library only sees parsed values.
    let global = RateLimitSpec {
        requests_per_min: cli.requests_per_min,
        burst: cli.burst,
    };
    let rate_map = rate_override_map(&cli.rate_limit);

    let client_config = ClientConfig::builder()
        .timeout_secs(cli.timeout_secs)
        .user_agent_suffix(cli.user_agent_suffix.clone())
        .build();
    // The RDAP client is not `Clone` but is `Send + Sync`, so share one across
    // workers behind an `Arc`.
    let client = Arc::new(create_client(&client_config)?);
    let store = Arc::new(MemoryBootstrapStore::new());
    let geofeed_client = Arc::new(
        reqwest::Client::builder()
            .timeout(Duration::from_secs(cli.timeout_secs))
            .build()?,
    );

    // Connect (and migrate) before any network work. The connection settings
    // come from the CLI's shared `DbArgs` (clap flag → env → default); this
    // worker cannot run without a database.
    let db_config = cli
        .db_args
        .to_db_config()
        .ok_or("DATABASE_URL is required (set --database-url or the DATABASE_URL env var)")?;
    let db = Db::connect(&db_config).await?;

    if !cli.dry_run {
        warm_up_bootstrap(&client, &store).await?;
    }

    let idle_poll = if cli.once {
        None
    } else {
        Some(Duration::from_secs(cli.idle_poll_secs))
    };
    let globals = WorkerGlobals {
        lease: Duration::from_secs(cli.lease_secs),
        max_attempts: cli.max_attempts,
        retry_backoff: Duration::from_secs(cli.retry_backoff_secs),
        claim_batch: cli.claim_batch,
        dry_run: cli.dry_run,
        max_items: cli.max_items,
        idle_poll,
        stale_sweep: cli.stale_sweep,
        stale_sweep_batch_size: cli.stale_sweep_batch_size,
        stale_sweep_max_delete_ratio: cli.stale_sweep_max_delete_ratio,
        metrics_enabled: cli.metrics_enabled,
        metrics_keep_days: cli.metrics_keep_days,
    };
    tracing::info!(
        mode = if cli.once { "once" } else { "serve" },
        workers = registries.len(),
        idle_poll_secs = if cli.once { 0 } else { cli.idle_poll_secs },
        "starting dequeue worker set"
    );

    // Spawn one worker per registry. The parent opens each worker's run row so it
    // can still close that row if the worker task panics (a panic unwinds past the
    // worker's own terminal write). Each worker owns its limiter and topic.
    let mut handles = Vec::with_capacity(registries.len());
    for registry in registries {
        let rate = effective_for(&rate_map, registry, global);
        let run_id = taskrun::start(&db, &dequeue_task_for(&registry), cli.keep_days).await?;
        tracing::info!(
            registry = %registry,
            topic = %topic_for(&registry),
            requests_per_min = rate.requests_per_min,
            burst = rate.burst,
            "spawning dequeue worker"
        );
        let handle = tokio::spawn(run_worker(
            db.clone(),
            Arc::clone(&client),
            Arc::clone(&store),
            Arc::clone(&geofeed_client),
            registry,
            rate,
            globals,
            run_id,
            Arc::clone(&shutdown),
        ));
        handles.push((registry, run_id, handle));
    }

    // Await every worker. A clean error is already recorded on the worker's own
    // run row; a panic is not (it unwinds past the worker's finish), so the
    // parent closes that row here. We aggregate totals and decide the exit code.
    let mut total = DequeueStats::default();
    let mut any_failed = false;
    for (registry, run_id, handle) in handles {
        match handle.await {
            Ok(Ok(stats)) => total += stats,
            Ok(Err(err)) => {
                any_failed = true;
                tracing::error!(registry = %registry, %err, "dequeue worker failed");
            }
            Err(join_err) => {
                any_failed = true;
                tracing::error!(registry = %registry, %join_err, "dequeue worker panicked");
                // Best-effort: close the run row the panicking worker left live.
                if let Err(rec_err) = taskrun::finish(
                    &db,
                    run_id,
                    task_runs::TaskRunStatus::Failed,
                    "{}",
                    Some("worker task panicked"),
                )
                .await
                {
                    tracing::warn!(%rec_err, registry = %registry, "failed to close panicked worker's run row");
                }
            }
        }
    }

    // Every worker has returned; stop the parked signal task before exiting.
    signal_task.abort();

    tracing::info!(
        processed = total.processed,
        queried = total.queried,
        saved = total.saved,
        geofeeds = total.geofeeds,
        geofeed_rows = total.geofeed_rows,
        geofeeds_new = total.geofeeds_new,
        geofeeds_changed = total.geofeeds_changed,
        geofeeds_cleared = total.geofeeds_cleared,
        geofeed_unchanged = total.geofeed_unchanged,
        discarded_asn = total.discarded_asn,
        skipped = total.skipped,
        not_found = total.not_found,
        failed = total.failed,
        failed_permanent = total.failed_permanent,
        rdap_failed = total.rdap_failed,
        rdap_status_failed = total.rdap_status_failed,
        geofeed_failed = total.geofeed_failed,
        store_failed = total.store_failed,
        stale_results_deleted = total.stale_results_deleted,
        stale_entries_cascaded = total.stale_entries_cascaded,
        stale_geofeed_errors_deleted = total.stale_geofeed_errors_deleted,
        stale_rdap_errors_deleted = total.stale_rdap_errors_deleted,
        stale_sweep_skips = total.stale_sweep_skips,
        geofeed_error_rows = total.geofeed_error_rows,
        rdap_error_rows = total.rdap_error_rows,
        "dequeue complete (all workers)"
    );

    if any_failed {
        return Err("one or more dequeue workers failed".into());
    }
    Ok(())
}

/// Run one registry's worker: drain its topic and finish the run row `run_id`
/// (opened by the parent so the parent can still close it if this task panics).
///
/// The run row is named `nro-dequeue/<registry>` so `nro-enqueue` can gate that
/// RIR independently.
#[allow(clippy::too_many_arguments)]
async fn run_worker(
    db: Db,
    client: Arc<RdapClient>,
    store: Arc<MemoryBootstrapStore>,
    geofeed_client: Arc<reqwest::Client>,
    registry: Registry,
    rate: RateLimitSpec,
    g: WorkerGlobals,
    run_id: i64,
    shutdown: Arc<Shutdown>,
) -> Result<DequeueStats, Box<dyn std::error::Error + Send + Sync>> {
    let topic = topic_for(&registry);

    // Bound the claim so a whole batch drains within one lease at the
    // configured rate. Without this, a large `--claim-batch` leaves the tail of
    // the batch `running` with an expired lease for minutes before the worker
    // reaches it (each row's lease is only renewed when it is reached), so a
    // second worker on the same topic could re-claim those rows. Capping to
    // `rate_per_min * lease_minutes` keeps every claimed row's lease alive until
    // the worker gets to it.
    let lease_minutes = (g.lease.as_secs() / 60).max(1) as i64;
    let lease_window = (rate.requests_per_min as i64)
        .saturating_mul(lease_minutes)
        .max(1);
    let claim_batch = g.claim_batch.min(lease_window);
    if claim_batch < g.claim_batch {
        tracing::debug!(
            registry = %registry,
            requested = g.claim_batch,
            effective = claim_batch,
            "claim batch capped to the lease/rate window"
        );
    }

    let config = DequeueConfig {
        requests_per_min: rate.requests_per_min,
        burst: rate.burst,
        lease: g.lease,
        max_attempts: g.max_attempts,
        retry_backoff: g.retry_backoff,
        claim_batch,
        dry_run: g.dry_run,
        max_items: g.max_items,
        idle_poll: g.idle_poll,
        run_id: Some(run_id),
        registry,
        stale_sweep: g.stale_sweep.then_some(stale::SweepConfig {
            batch_size: g.stale_sweep_batch_size,
            max_delete_ratio: g.stale_sweep_max_delete_ratio,
            dry_run: g.dry_run,
        }),
        metrics: g.metrics_enabled.then_some(MetricsConfig {
            keep_days: g.metrics_keep_days,
        }),
    };

    match dequeue_all(
        &db,
        &topic,
        &client,
        &store,
        &geofeed_client,
        &config,
        &shutdown,
    )
    .await
    {
        Ok(stats) => {
            // Best-effort: a transient terminal-write failure must not mask a
            // drain that actually succeeded (nor flip the process exit code).
            let detail = stats_detail(registry, rate, g.dry_run, &stats);
            if let Err(err) = taskrun::finish(
                &db,
                run_id,
                task_runs::TaskRunStatus::Completed,
                &detail,
                None,
            )
            .await
            {
                tracing::warn!(%err, registry = %registry, "failed to record dequeue completion; drain succeeded");
            }
            Ok(stats)
        }
        Err(err) => {
            // Record the failure best-effort, then surface the original error.
            if let Err(rec_err) = taskrun::finish(
                &db,
                run_id,
                task_runs::TaskRunStatus::Failed,
                "{}",
                Some(&err.to_string()),
            )
            .await
            {
                tracing::warn!(%rec_err, registry = %registry, "failed to record dequeue failure");
            }
            Err(err.into())
        }
    }
}

/// Build the per-worker `task_runs` detail JSON (registry, resolved rate, stats).
fn stats_detail(
    registry: Registry,
    rate: RateLimitSpec,
    dry_run: bool,
    stats: &DequeueStats,
) -> String {
    serde_json::json!({
        "registry": registry.to_string(),
        "requests_per_min": rate.requests_per_min,
        "burst": rate.burst,
        "processed": stats.processed,
        "queried": stats.queried,
        "saved": stats.saved,
        "geofeeds": stats.geofeeds,
        "geofeed_rows": stats.geofeed_rows,
        "geofeeds_new": stats.geofeeds_new,
        "geofeeds_changed": stats.geofeeds_changed,
        "geofeeds_cleared": stats.geofeeds_cleared,
        "geofeed_unchanged": stats.geofeed_unchanged,
        "geofeed_contained": stats.geofeed_contained,
        "geofeed_partially_overclaimed": stats.geofeed_partially_overclaimed,
        "geofeed_overclaimed": stats.geofeed_overclaimed,
        "geofeed_not_applicable": stats.geofeed_not_applicable,
        "geofeeds_invalid": stats.geofeeds_invalid,
        "geofeed_lines_recovered": stats.geofeed_lines_recovered,
        "geofeeds_signed": stats.geofeeds_signed,
        "sig_contained": stats.sig_contained,
        "sig_partially_overclaimed": stats.sig_partially_overclaimed,
        "sig_overclaimed": stats.sig_overclaimed,
        "sig_not_applicable": stats.sig_not_applicable,
        "sig_query_contained": stats.sig_query_contained,
        "sig_query_partially_overclaimed": stats.sig_query_partially_overclaimed,
        "sig_query_overclaimed": stats.sig_query_overclaimed,
        "sig_query_not_applicable": stats.sig_query_not_applicable,
        "discarded_asn": stats.discarded_asn,
        "skipped": stats.skipped,
        "not_found": stats.not_found,
        "failed": stats.failed,
        "failed_permanent": stats.failed_permanent,
        // These four keys mirror `FailureStage::Display` + `_failed` (see the
        // module docs); a rename on one side must be applied to the other and
        // to the README table.
        "rdap_failed": stats.rdap_failed,
        "rdap_status_failed": stats.rdap_status_failed,
        "geofeed_failed": stats.geofeed_failed,
        "store_failed": stats.store_failed,
        "stale_results_deleted": stats.stale_results_deleted,
        "stale_entries_cascaded": stats.stale_entries_cascaded,
        "stale_geofeed_errors_deleted": stats.stale_geofeed_errors_deleted,
        "stale_rdap_errors_deleted": stats.stale_rdap_errors_deleted,
        "stale_sweep_skips": stats.stale_sweep_skips,
        "geofeed_error_rows": stats.geofeed_error_rows,
        "rdap_error_rows": stats.rdap_error_rows,
        "dry_run": dry_run,
    })
    .to_string()
}

/// Pre-fetch the IPv4 and IPv6 IANA bootstrap registries so the first real
/// query does not pay the bootstrap download and any bootstrap error surfaces
/// up front rather than mid-drain.
async fn warm_up_bootstrap(
    client: &RdapClient,
    store: &MemoryBootstrapStore,
) -> Result<(), Box<dyn std::error::Error>> {
    let v4 = QueryType::IpV4Addr(Ipv4Addr::new(1, 0, 0, 1));
    let v6 = QueryType::IpV6Addr(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0));
    qtype_to_bootstrap_url(client, store, &v4, |_| {}).await?;
    qtype_to_bootstrap_url(client, store, &v6, |_| {}).await?;
    tracing::info!("IANA bootstrap warmed up (ipv4 + ipv6)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rate env vars the CLI reads through clap's `env` feature.
    const RATE_ENV_KEYS: [&str; 3] = ["NRO_REQUESTS_PER_MIN", "NRO_BURST", "NRO_RATE_LIMITS"];

    /// The drain-edge stale-sweep env vars the CLI reads.
    const STALE_ENV_KEYS: [&str; 3] = [
        "NRO_STALE_SWEEP",
        "NRO_STALE_SWEEP_BATCH_SIZE",
        "NRO_STALE_SWEEP_MAX_DELETE_RATIO",
    ];

    /// Clear every env var this binary's CLI reads (rate + stale sweep).
    /// Every env-touching test calls this first (directly or via a setter)
    /// so a panicking test's leftovers can't leak forward into another's
    /// parse.
    fn clear_all_env() {
        for key in RATE_ENV_KEYS.into_iter().chain(STALE_ENV_KEYS) {
            // SAFETY: the rule for this module is that every test that reads
            // or mutates the environment carries `#[serial(env)]`, so no
            // two env-touching tests run concurrently and no other thread
            // reads the environment while these mutations run. Do not add
            // non-serial tests that touch the environment to this binary.
            unsafe { std::env::remove_var(key) };
        }
    }

    /// Clear the rate env vars (and the sweep vars, so a leftover from a
    /// sweep test can't flip a rate test's defaults).
    fn clear_rate_env() {
        clear_all_env();
    }

    /// Clear the stale-sweep env vars (and the rate vars — see
    /// `clear_rate_env`).
    fn clear_stale_env() {
        clear_all_env();
    }

    fn set_rate_env(pairs: &[(&str, &str)]) {
        clear_all_env();
        for (key, value) in pairs {
            // SAFETY: see `clear_all_env` — all env mutation here happens
            // under the `#[serial(env)]` key.
            unsafe { std::env::set_var(key, value) };
        }
    }

    fn set_stale_env(pairs: &[(&str, &str)]) {
        clear_all_env();
        for (key, value) in pairs {
            // SAFETY: see `clear_all_env` — all env mutation here happens
            // under the `#[serial(env)]` key.
            unsafe { std::env::set_var(key, value) };
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn env_supplies_values_when_no_flags_given() {
        // GIVEN the rate env vars set and no CLI flags
        set_rate_env(&[("NRO_REQUESTS_PER_MIN", "3"), ("NRO_BURST", "2")]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["nro-dequeue"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.requests_per_min, 3);
        assert_eq!(cli.burst, 2);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN env values and conflicting CLI flags
        set_rate_env(&[("NRO_REQUESTS_PER_MIN", "3"), ("NRO_BURST", "2")]);
        // WHEN parsing with explicit flags
        let cli = Cli::try_parse_from(["nro-dequeue", "--requests-per-min", "9", "--burst", "4"])
            .expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.requests_per_min, 9);
        assert_eq!(cli.burst, 4);
    }

    #[test]
    #[serial_test::serial(env)]
    fn built_in_defaults_apply_when_env_unset() {
        // GIVEN no env and no flags
        clear_rate_env();
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-dequeue"]).expect("parse");
        // THEN the built-in defaults hold
        assert_eq!(cli.requests_per_min, DEFAULT_REQUESTS_PER_MIN);
        assert_eq!(cli.burst, DEFAULT_BURST);
    }

    #[test]
    #[serial_test::serial(env)]
    fn rate_limits_env_splits_on_commas() {
        // GIVEN a comma-separated NRO_RATE_LIMITS value
        set_rate_env(&[("NRO_RATE_LIMITS", "arin=3/2,apnic=8")]);
        // WHEN parsing with no flags
        let cli = Cli::try_parse_from(["nro-dequeue"]).expect("parse");
        // THEN clap has already parsed each entry into a registry + override
        assert_eq!(
            cli.rate_limit,
            vec![
                (
                    Registry::Arin,
                    RateLimitOverride {
                        requests_per_min: 3,
                        burst: Some(2)
                    }
                ),
                (
                    Registry::Apnic,
                    RateLimitOverride {
                        requests_per_min: 8,
                        burst: None
                    }
                ),
            ]
        );
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_rate_limit_flag_replaces_env() {
        // GIVEN env entries and an explicit --rate-limit flag
        set_rate_env(&[("NRO_RATE_LIMITS", "arin=3,apnic=8")]);
        // WHEN parsing with the flag
        let cli = Cli::try_parse_from(["nro-dequeue", "--rate-limit", "arin=99"]).expect("parse");
        // THEN the flag replaces the env list entirely (no merge)
        assert_eq!(cli.rate_limit.len(), 1);
        assert_eq!(cli.rate_limit[0].0, Registry::Arin);
        assert_eq!(cli.rate_limit[0].1.requests_per_min, 99);
    }

    #[test]
    #[serial_test::serial(env)]
    fn invalid_env_value_is_rejected_by_the_value_parser() {
        // GIVEN a non-integer NRO_REQUESTS_PER_MIN
        set_rate_env(&[("NRO_REQUESTS_PER_MIN", "abc")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-dequeue"]).expect_err("should fail");
        // THEN clap rejects it through the same range parser as CLI values
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("invalid value 'abc'"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn out_of_range_env_is_rejected_by_the_value_parser() {
        // GIVEN an in-range-looking but over-max NRO_BURST
        set_rate_env(&[("NRO_BURST", "999")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-dequeue"]).expect_err("should fail");
        // THEN the shared bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("out of range"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn whitespace_padded_scalar_env_is_trimmed() {
        // GIVEN a padded NRO_REQUESTS_PER_MIN value
        set_rate_env(&[("NRO_REQUESTS_PER_MIN", " 6 ")]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-dequeue"]).expect("parse");
        // THEN the parser trims the padding (clap itself does not)
        assert_eq!(cli.requests_per_min, 6);
    }

    #[test]
    #[serial_test::serial(env)]
    fn rate_limits_env_with_trailing_comma_is_rejected() {
        // GIVEN NRO_RATE_LIMITS with a trailing comma
        set_rate_env(&[("NRO_RATE_LIMITS", "arin=3,")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-dequeue"]).expect_err("trailing comma must fail");
        // THEN clap rejects the empty entry at parse time, like a bad scalar
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty entry"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_scalar_env_is_rejected() {
        // GIVEN a blank NRO_REQUESTS_PER_MIN (a forgotten value in an env file)
        set_rate_env(&[("NRO_REQUESTS_PER_MIN", "")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-dequeue"]).expect_err("blank must fail");
        // THEN it is an explicit validation error, not a silent fallback to
        // the default
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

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
        // GIVEN malformed, out-of-range or blank entries
        // THEN each is rejected
        assert!(parse_rate_limit_entry("arin").is_err()); // no '='
        assert!(parse_rate_limit_entry("nope=10").is_err()); // unknown registry
        assert!(parse_rate_limit_entry("arin=abc").is_err()); // non-integer rate
        assert!(parse_rate_limit_entry("arin=0").is_err()); // rate below min
        assert!(parse_rate_limit_entry("arin=700").is_err()); // rate above max
        assert!(parse_rate_limit_entry("arin=10/0").is_err()); // burst below min
        assert!(parse_rate_limit_entry("").is_err()); // empty
        assert!(parse_rate_limit_entry("   ").is_err()); // blank
    }

    #[test]
    fn parse_rate_limit_entry_accepts_padded_input() {
        // GIVEN an entry with surrounding whitespace (clap does not trim env
        // values before handing them over)
        // WHEN parsed
        let (reg, ov) = parse_rate_limit_entry("  arin=3/2  ").expect("parse");
        // THEN the padding is tolerated
        assert_eq!(reg, Registry::Arin);
        assert_eq!(ov.requests_per_min, 3);
        assert_eq!(ov.burst, Some(2));
    }

    #[test]
    fn rate_override_map_is_last_wins_on_duplicate_registries() {
        // GIVEN parsed entries where arin appears twice
        let entries = vec![
            (
                Registry::Arin,
                RateLimitOverride {
                    requests_per_min: 3,
                    burst: Some(2),
                },
            ),
            (
                Registry::Apnic,
                RateLimitOverride {
                    requests_per_min: 8,
                    burst: None,
                },
            ),
            (
                Registry::Arin,
                RateLimitOverride {
                    requests_per_min: 99,
                    burst: None,
                },
            ),
        ];
        // WHEN built into the override map
        let map = rate_override_map(&entries);
        // THEN arin takes the last entry and apnic is untouched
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
    fn stats_detail_reports_each_failure_stage_under_its_own_key() {
        // GIVEN stats whose four stage counters hold distinct values
        let stats = DequeueStats {
            rdap_failed: 1,
            rdap_status_failed: 2,
            geofeed_failed: 3,
            store_failed: 4,
            failed: 10,
            failed_permanent: 5,
            ..Default::default()
        };
        let rate = RateLimitSpec {
            requests_per_min: 6,
            burst: 1,
        };
        // WHEN the run-detail JSON is built
        let detail: serde_json::Value =
            serde_json::from_str(&stats_detail(Registry::Apnic, rate, false, &stats))
                .expect("detail is json");
        // THEN each stage counter is reported under its own key. The key names
        // mirror `FailureStage::Display` + `_failed`, and that side is pinned
        // by its own test — this pins the summary side, so a rename that
        // updates one and not the other fails somewhere.
        assert_eq!(detail["rdap_failed"], 1);
        assert_eq!(detail["rdap_status_failed"], 2);
        assert_eq!(detail["geofeed_failed"], 3);
        assert_eq!(detail["store_failed"], 4);
        assert_eq!(detail["failed"], 10);
        // AND the permanent subset is reported beside the total
        assert_eq!(detail["failed_permanent"], 5);
    }

    #[test]
    fn stats_detail_reports_the_stale_sweep_counters() {
        // GIVEN stats carrying drain-edge sweep results
        let stats = DequeueStats {
            stale_results_deleted: 7,
            stale_entries_cascaded: 21,
            stale_geofeed_errors_deleted: 3,
            stale_rdap_errors_deleted: 5,
            stale_sweep_skips: 2,
            ..Default::default()
        };
        let rate = RateLimitSpec {
            requests_per_min: 6,
            burst: 1,
        };
        // WHEN the run-detail JSON is built
        let detail: serde_json::Value =
            serde_json::from_str(&stats_detail(Registry::Apnic, rate, false, &stats))
                .expect("detail is json");
        // THEN each sweep counter is reported under its own key
        assert_eq!(detail["stale_results_deleted"], 7);
        assert_eq!(detail["stale_entries_cascaded"], 21);
        assert_eq!(detail["stale_geofeed_errors_deleted"], 3);
        assert_eq!(detail["stale_rdap_errors_deleted"], 5);
        assert_eq!(detail["stale_sweep_skips"], 2);
    }

    #[test]
    fn stats_detail_reports_the_geofeed_change_counters() {
        // GIVEN stats carrying geofeed change-classification results
        let stats = DequeueStats {
            geofeeds_new: 1,
            geofeeds_changed: 2,
            geofeeds_cleared: 3,
            geofeed_unchanged: 4,
            ..Default::default()
        };
        let rate = RateLimitSpec {
            requests_per_min: 6,
            burst: 1,
        };
        // WHEN the run-detail JSON is built
        let detail: serde_json::Value =
            serde_json::from_str(&stats_detail(Registry::Apnic, rate, false, &stats))
                .expect("detail is json");
        // THEN each change counter is reported under its own key
        assert_eq!(detail["geofeeds_new"], 1);
        assert_eq!(detail["geofeeds_changed"], 2);
        assert_eq!(detail["geofeeds_cleared"], 3);
        assert_eq!(detail["geofeed_unchanged"], 4);
    }

    #[test]
    #[serial_test::serial(env)]
    fn stale_sweep_is_on_by_default() {
        // GIVEN no sweep env and no flags
        clear_stale_env();
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-dequeue"]).expect("parse");
        // THEN the drain-edge sweep is enabled with the library defaults
        assert!(cli.stale_sweep);
        assert_eq!(cli.stale_sweep_batch_size, stale::DEFAULT_BATCH_SIZE);
        assert_eq!(
            cli.stale_sweep_max_delete_ratio,
            stale::DEFAULT_MAX_DELETE_RATIO
        );
    }

    #[test]
    #[serial_test::serial(env)]
    fn stale_sweep_env_can_turn_it_off() {
        // GIVEN the boolean env var set false
        set_stale_env(&[("NRO_STALE_SWEEP", "false")]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-dequeue"]).expect("parse");
        // THEN the sweep is disabled
        assert!(!cli.stale_sweep);
    }

    #[test]
    #[serial_test::serial(env)]
    fn stale_sweep_flag_overrides_env() {
        // GIVEN the env disables the sweep
        set_stale_env(&[("NRO_STALE_SWEEP", "false")]);
        // WHEN the CLI explicitly enables it
        let cli = Cli::try_parse_from(["nro-dequeue", "--stale-sweep", "true"]).expect("parse");
        // THEN the CLI wins
        assert!(cli.stale_sweep);
    }

    #[test]
    #[serial_test::serial(env)]
    fn stale_sweep_tunables_come_from_env() {
        // GIVEN the tunable env vars
        set_stale_env(&[
            ("NRO_STALE_SWEEP_BATCH_SIZE", "1234"),
            ("NRO_STALE_SWEEP_MAX_DELETE_RATIO", "0.02"),
        ]);
        // WHEN parsing with no flags
        let cli = Cli::try_parse_from(["nro-dequeue"]).expect("parse");
        // THEN both tunables are picked up
        assert_eq!(cli.stale_sweep_batch_size, 1234);
        assert_eq!(cli.stale_sweep_max_delete_ratio, 0.02);
    }

    #[test]
    #[serial_test::serial(env)]
    fn stale_sweep_invalid_bool_env_is_rejected() {
        // GIVEN a non-boolean sweep flag value
        set_stale_env(&[("NRO_STALE_SWEEP", "maybe")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-dequeue"]).expect_err("non-boolean must fail");
        // THEN clap rejects it rather than guessing
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    #[serial_test::serial(env)]
    fn stale_sweep_batch_size_bounds_are_enforced() {
        // GIVEN a zero and an over-max batch size
        for raw in ["0", "100001"] {
            set_stale_env(&[("NRO_STALE_SWEEP_BATCH_SIZE", raw)]);
            // WHEN parsing
            let err =
                Cli::try_parse_from(["nro-dequeue"]).expect_err("out-of-range batch must fail");
            // THEN the bounded parser rejects it
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{raw:?} should be rejected"
            );
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn stale_sweep_ratio_validation_rejects_guard_disabling_values() {
        // GIVEN values that parse as `f64` but must not silently disable the
        // volume guard (NaN compares false against everything)
        for raw in ["nan", "NaN", "-0.1", "1.5", "inf", "  "] {
            set_stale_env(&[("NRO_STALE_SWEEP_MAX_DELETE_RATIO", raw)]);
            // WHEN parsing
            let err = Cli::try_parse_from(["nro-dequeue"]).expect_err("invalid ratio must fail");
            // THEN it is a validation error, never a silent pass
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{raw:?} should be rejected"
            );
        }
    }

    #[test]
    fn stale_sweep_ratio_accepts_the_valid_range() {
        // GIVEN the endpoints and an interior value
        for raw in ["0", "0.05", "1", " 0.5 "] {
            // WHEN parsed
            let v = parse_stale_sweep_max_delete_ratio(raw)
                .unwrap_or_else(|e| panic!("{raw:?} should parse: {e}"));
            // THEN it round-trips within bounds
            assert!((0.0..=1.0).contains(&v), "{raw:?} out of range");
        }
    }
}
