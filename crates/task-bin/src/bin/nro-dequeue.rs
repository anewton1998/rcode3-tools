//! `nro-dequeue` — drain the per-registry NRO queues and query RDAP.
//!
//! For every IP delegation record in the queue this binary issues an RDAP
//! query through `icann-rdap-client` (resolved via the IANA bootstrap), UPSERTs
//! the JSON response into the `rdap_results` table, and downloads any RFC 9877
//! geofeed file the response advertises. AS-number (`asn`/`autnum`) records are
//! discarded.
//!
//! **One process, one worker per RIR.** Launching the binary starts a worker for
//! every registry (or the subset given by `--registry`). Each worker drains its
//! own registry-scoped topic (`nro-delegations/<registry>`) and enforces its own
//! per-host token bucket, so one slow or heavily-limited RIR never throttles the
//! others. Each worker records its own `task_runs` row (`nro-dequeue/<registry>`)
//! and heartbeats it idle/running — the signal `nro-enqueue` gates on per RIR.
//!
//! **Rate limiting** is per registry: a global `--requests-per-min`/`--burst`
//! (env `NRO_REQUESTS_PER_MIN`/`NRO_BURST`) is the default, and
//! `--rate-limit REG=RPM[/BURST]` (env `NRO_RATE_LIMITS`) overrides it for a
//! named registry.
//!
//! By default the process runs as a **persistent worker set**: when a queue is
//! empty its worker sleeps `--idle-poll-secs` and re-checks instead of exiting.
//! A single SIGTERM (or Ctrl-C) shuts **all** workers down gracefully: each stops
//! claiming new rounds, releases every claimed-but-unstarted row back to
//! `pending`, and lets its one in-flight item finish before the process exits.
//! Pass `--once` for the drain-and-exit behaviour.
//!
//! The classification, rate limiting and the async claim loop all live in
//! `task_bin::nro_dequeue`; this binary is a thin CLI that wires up the clients,
//! the database, the per-registry fan-out, the shutdown signal and the tracing
//! subscriber.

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
use task_bin::nro_dequeue::{
    DequeueConfig, DequeueStats, RateLimitSpec, dequeue_all, effective_for, resolve_rate_limits,
};
use task_bin::nro_queue::{dequeue_task_for, topic_for};
use task_bin::shutdown::{Shutdown, wait_for_termination};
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

/// Dequeue the per-registry NRO queues and query RDAP for each IP record.
#[derive(Parser)]
#[command(name = "nro-dequeue", version, about)]
struct Cli {
    /// Registry to serve (repeatable). Defaults to all five RIRs when omitted.
    #[arg(long, value_parser = parse_registry)]
    registry: Vec<Registry>,

    /// Per-registry rate override: `REG=RPM[/BURST]` (repeatable), e.g.
    /// `--rate-limit arin=10/2`. Overrides the global rate for that registry;
    /// an omitted `BURST` keeps the global burst.
    #[arg(long)]
    rate_limit: Vec<String>,

    /// Global sustained rate (requests per minute) to the same server.
    /// Overridden per registry by `--rate-limit`. Env: `NRO_REQUESTS_PER_MIN`.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=600))]
    requests_per_min: Option<u32>,

    /// Global token-bucket burst capacity per server. Overridden per registry by
    /// `--rate-limit`. Env: `NRO_BURST`.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
    burst: Option<u32>,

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
}

/// Parse a `--registry` value into a [`Registry`] with a friendly error.
fn parse_registry(s: &str) -> Result<Registry, String> {
    s.parse::<Registry>()
        .map_err(|_| format!("unknown registry {s:?} (expected arin|ripencc|apnic|lacnic|afrinic)"))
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
}

#[tokio::main]
async fn main() -> ExitCode {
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

    // Resolve the global rate + per-registry overrides from CLI + env.
    let default = RateLimitSpec {
        requests_per_min: DEFAULT_REQUESTS_PER_MIN,
        burst: DEFAULT_BURST,
    };
    let (global, rate_map) = resolve_rate_limits(
        cli.requests_per_min,
        cli.burst,
        &cli.rate_limit,
        default,
        |key| std::env::var(key).ok(),
    )?;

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

    // Connect (and migrate) before any network work.
    let db = Db::connect_from_env().await?;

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
        discarded_asn = total.discarded_asn,
        skipped = total.skipped,
        failed = total.failed,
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
        "geofeed_contained": stats.geofeed_contained,
        "geofeed_partially_overclaimed": stats.geofeed_partially_overclaimed,
        "geofeed_overclaimed": stats.geofeed_overclaimed,
        "geofeed_not_applicable": stats.geofeed_not_applicable,
        "geofeeds_invalid": stats.geofeeds_invalid,
        "geofeeds_signed": stats.geofeeds_signed,
        "sig_contained": stats.sig_contained,
        "sig_partially_overclaimed": stats.sig_partially_overclaimed,
        "sig_overclaimed": stats.sig_overclaimed,
        "sig_not_applicable": stats.sig_not_applicable,
        "discarded_asn": stats.discarded_asn,
        "skipped": stats.skipped,
        "failed": stats.failed,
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
