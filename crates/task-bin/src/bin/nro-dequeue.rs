//! `nro-dequeue` — drain the `nro-delegations` Postgres queue and query RDAP.
//!
//! For every IP delegation record in the queue this binary issues an RDAP
//! query through `icann-rdap-client` (resolved via the IANA bootstrap), UPSERTs
//! the JSON response into the `rdap_results` table, and downloads any RFC 9877
//! geofeed file the response advertises. AS-number (`asn`/`autnum`) records are
//! discarded. Work is claimed one-registry-per-round with a lease (so the run is
//! crash-safe and concurrent-safe), and queries are rate limited by a per-host
//! token bucket (`--requests-per-min` sustained rate, `--burst` capacity).
//!
//! By default the binary runs as a **persistent worker**: when the queue is
//! empty it sleeps `--idle-poll-secs` and re-checks instead of exiting, so it
//! stays resident and picks up newly enqueued work. It shuts down gracefully on
//! SIGTERM (or Ctrl-C): it stops claiming new rounds, releases every
//! claimed-but-unstarted row back to `pending`, and lets the one in-flight item
//! finish before exiting cleanly. Pass `--once` for the old drain-and-exit
//! behaviour.
//!
//! The classification, rate limiting and the async claim loop all live in
//! `task_bin::nro_dequeue`; this binary is a thin CLI that wires up the
//! clients, the database, the shutdown signal and the tracing subscriber.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use db::{Db, task_runs};
use icann_rdap_client::http::Client as RdapClient;
use icann_rdap_client::iana::qtype_to_bootstrap_url;
use icann_rdap_client::prelude::{ClientConfig, MemoryBootstrapStore, QueryType, create_client};
use task_bin::nro_dequeue::{DequeueConfig, dequeue_all};
use task_bin::shutdown::{Shutdown, wait_for_termination};
use task_bin::taskrun;

/// The `task_runs` task name this binary records under.
const TASK_NAME: &str = "nro-dequeue";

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
/// Default number of jobs claimed per round (one per registry, up to this cap).
const DEFAULT_CLAIM_BATCH: i64 = 50;
/// Default idle poll interval (seconds) when the queue is empty in serve mode.
const DEFAULT_IDLE_POLL_SECS: u64 = 30;

/// Dequeue the NRO Postgres queue and query RDAP for each IP record.
#[derive(Parser)]
#[command(name = "nro-dequeue", version, about)]
struct Cli {
    /// Sustained rate (requests per minute) to the same server.
    #[arg(
        long,
        default_value_t = DEFAULT_REQUESTS_PER_MIN,
        value_parser = clap::value_parser!(u32).range(1..=600)
    )]
    requests_per_min: u32,

    /// Token-bucket burst capacity per server (max instantaneous queries).
    #[arg(
        long,
        default_value_t = DEFAULT_BURST,
        value_parser = clap::value_parser!(u32).range(1..=100)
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

    /// Jobs claimed per round (one per registry, up to this cap).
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

    /// Stop after this many IP records (caps a run for testing; the rest of
    /// the queue is left pending). Defaults to draining the whole queue.
    #[arg(long, value_parser = clap::value_parser!(usize))]
    max_items: Option<usize>,

    /// Idle poll interval (seconds) when the queue is empty in serve mode; the
    /// worker sleeps this long between claim rounds, waking early on SIGTERM.
    /// Ignored with --once.
    #[arg(
        long,
        default_value_t = DEFAULT_IDLE_POLL_SECS,
        value_parser = clap::value_parser!(u64).range(1..=3_600)
    )]
    idle_poll_secs: u64,

    /// Drain the queue and exit when empty instead of running as a persistent
    /// worker that idles until SIGTERM.
    #[arg(long)]
    once: bool,

    /// Days of this task's own completed/failed run history to keep; older
    /// terminal runs are pruned at startup. Live runs are never touched.
    #[arg(long, default_value_t = taskrun::DEFAULT_KEEP_DAYS, value_parser = clap::value_parser!(u64).range(1..))]
    keep_days: u64,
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

/// Wire up the RDAP + geofeed clients and the database, then run the pipeline.
async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    // Register the termination handler first so a SIGTERM/Ctrl-C that arrives
    // during startup is not missed; it flips the shared flag the drain loop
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

    let config = ClientConfig::builder()
        .timeout_secs(cli.timeout_secs)
        .user_agent_suffix(cli.user_agent_suffix.clone())
        .build();
    let client = create_client(&config)?;
    let store = MemoryBootstrapStore::new();
    let geofeed_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(cli.timeout_secs))
        .build()?;

    // Connect (and migrate) before any network work.
    let db = Db::connect_from_env().await?;

    // Open the run-history row and prune this task's old terminal runs. The
    // run id is threaded into the loop so it can heartbeat idle/running each
    // round — the signal `nro-enqueue` gates on.
    let run_id = taskrun::start(&db, TASK_NAME, cli.keep_days).await?;

    if !cli.dry_run {
        warm_up_bootstrap(&client, &store).await?;
    }

    let idle_poll = if cli.once {
        None
    } else {
        Some(Duration::from_secs(cli.idle_poll_secs))
    };
    tracing::info!(
        mode = if cli.once { "once" } else { "serve" },
        idle_poll_secs = if cli.once { 0 } else { cli.idle_poll_secs },
        "starting dequeue worker"
    );

    let dequeue_config = DequeueConfig {
        requests_per_min: cli.requests_per_min,
        burst: cli.burst,
        lease: Duration::from_secs(cli.lease_secs),
        max_attempts: cli.max_attempts,
        retry_backoff: Duration::from_secs(cli.retry_backoff_secs),
        claim_batch: cli.claim_batch,
        dry_run: cli.dry_run,
        max_items: cli.max_items,
        idle_poll,
        run_id: Some(run_id),
    };

    let result = dequeue_all(
        &db,
        &client,
        &store,
        &geofeed_client,
        &dequeue_config,
        &shutdown,
    )
    .await;

    // The drain returned (queue drained, `--max-items` hit, or graceful
    // shutdown); stop the parked signal task before exiting.
    signal_task.abort();

    let stats = match result {
        Ok(stats) => {
            let detail = serde_json::json!({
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
                "dry_run": cli.dry_run,
            })
            .to_string();
            taskrun::finish(
                &db,
                run_id,
                task_runs::TaskRunStatus::Completed,
                &detail,
                None,
            )
            .await?;
            stats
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
                tracing::warn!(%rec_err, "failed to record dequeue failure");
            }
            return Err(err.into());
        }
    };

    tracing::info!(
        processed = stats.processed,
        queried = stats.queried,
        saved = stats.saved,
        geofeeds = stats.geofeeds,
        geofeed_rows = stats.geofeed_rows,
        geofeed_contained = stats.geofeed_contained,
        geofeed_partially_overclaimed = stats.geofeed_partially_overclaimed,
        geofeed_overclaimed = stats.geofeed_overclaimed,
        geofeed_not_applicable = stats.geofeed_not_applicable,
        geofeeds_invalid = stats.geofeeds_invalid,
        geofeeds_signed = stats.geofeeds_signed,
        sig_contained = stats.sig_contained,
        sig_partially_overclaimed = stats.sig_partially_overclaimed,
        sig_overclaimed = stats.sig_overclaimed,
        sig_not_applicable = stats.sig_not_applicable,
        discarded_asn = stats.discarded_asn,
        skipped = stats.skipped,
        failed = stats.failed,
        "dequeue complete"
    );
    Ok(())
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
