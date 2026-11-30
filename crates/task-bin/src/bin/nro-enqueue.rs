//! `nro-enqueue` — read the latest NRO extended-stats file from the work
//! directory and enqueue each delegation entry into the durable Postgres queue.
//!
//! The companion `nro-extended-stats` binary downloads timestamped snapshots
//! (`work/nro-delegated-stats-<stamp>`). This binary picks the most recent of
//! those (or an explicit `--stats-file`), streams it, and pushes every
//! per-RIR delegation record into the `db` crate's job queue under the
//! `nro-delegations` topic. The NRO serial record, the aggregate-summary
//! records and the IANA reserved records are skipped.
//!
//! Enqueue is content-addressed by default: each row's dedup key is the
//! record line itself, so a delegation unchanged across snapshots is never
//! re-queued and only new or changed records insert. `--refresh` salts the
//! key with the file's NRO serial instead, re-queuing every line of the
//! snapshot for a full refresh (still idempotent per serial).
//!
//! **Per-registry idle gate.** Before inserting, the binary reads every RIR
//! dequeue worker's live `task_runs` row (`nro-dequeue/<registry>`). A record
//! is enqueued only if its registry's worker reports `idle` with a heartbeat no
//! older than `--dequeue-idle-max-secs`; records for a still-draining (or
//! crashed, or never-run) registry are skipped (counted `skipped_busy`) so that
//! RIR's queue never accumulates two snapshots' worth of backlog. The run
//! refuses (exits non-zero) only when **nothing** could be enqueued — i.e. no
//! registry is idle. `--force` enqueues to every registry regardless (for
//! bootstrap and `--once`-style setups). The observed per-registry states are
//! recorded in this run's `detail` either way.
//!
//! The gate is a check-then-insert and does **not** serialize concurrent
//! enqueuers: two overlapping `nro-enqueue` runs could both pass the gate and
//! both insert. It assumes a single enqueuer (the shipped supercronic crontab
//! never overlaps the same entry). `--dequeue-idle-max-secs` must stay larger
//! than the dequeue workers' `--idle-poll-secs`, or a healthy idle worker
//! reads as crashed.
//!
//! The record classification lives in `task_bin::nro` and the DB-backed
//! pipeline in `task_bin::nro_queue`; this binary is a thin CLI that resolves
//! the input file, connects the database and reports the result.

use std::collections::HashSet;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, UNIX_EPOCH};

use clap::Parser;
use db::{
    Db,
    results::{Registry, all_registries},
    task_runs,
};
use task_bin::nro::{self, NRO_BASE_NAME, NroError};
use task_bin::nro_queue::{dequeue_task_for, enqueue_stats};
use task_bin::taskrun::{self, WorkerState};

/// Default number of entries buffered per insert batch (one flush per batch).
const DEFAULT_BATCH_SIZE: usize = 1000;
/// Default staleness ceiling for a dequeue worker's heartbeat. Comfortably
/// larger than the dequeue's default 30 s idle poll so a healthy idle worker
/// always passes, while a crashed one goes stale.
const DEFAULT_DEQUEUE_IDLE_MAX_SECS: u64 = 120;

/// Enqueue the latest NRO extended-stats file into the Postgres job queue.
#[derive(Parser)]
#[command(name = "nro-enqueue", version, about)]
struct Cli {
    /// Work directory that holds the timestamped stats files.
    #[arg(long, default_value = "work")]
    work_dir: PathBuf,

    /// Base name used to discover the latest stats file in the work directory.
    #[arg(long, default_value = NRO_BASE_NAME)]
    base_name: String,

    /// Explicit stats file to read instead of auto-discovering the latest.
    #[arg(long)]
    stats_file: Option<PathBuf>,

    /// Force a full refresh: salt the per-row dedup key with the file's NRO
    /// serial so every line of this snapshot re-enqueues, even records already
    /// queued from earlier files. Without it, dedup is content-addressed and
    /// only new or changed records insert.
    #[arg(long)]
    refresh: bool,

    /// Number of entries buffered per insert batch.
    #[arg(
        long,
        default_value_t = DEFAULT_BATCH_SIZE as u64,
        value_parser = clap::value_parser!(u64).range(1..=1_000_000)
    )]
    batch_size: u64,

    /// Skip the per-registry idle gate and enqueue to every registry even if its
    /// `nro-dequeue` worker has not drained. Without it, records for a registry
    /// whose worker is not idle are skipped, and the run refuses (exits
    /// non-zero) only if no registry's worker is idle.
    #[arg(long)]
    force: bool,

    /// How stale (seconds) the dequeue worker's heartbeat may be and still
    /// count as idle. A heartbeat older than this means the worker died rather
    /// than went idle.
    #[arg(
        long,
        default_value_t = DEFAULT_DEQUEUE_IDLE_MAX_SECS,
        value_parser = clap::value_parser!(u64).range(1..=86_400)
    )]
    dequeue_idle_max_secs: u64,

    /// Days of this task's own completed/failed run history to keep; older
    /// terminal runs are pruned at startup. Live runs are never touched.
    #[arg(long, default_value_t = taskrun::DEFAULT_KEEP_DAYS, value_parser = clap::value_parser!(u64).range(1..))]
    keep_days: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nro-enqueue: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Resolve the input file, connect the database, and run the enqueue pipeline.
async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let stats_path = resolve_stats_file(cli)?;

    // Read the first line once: validate the payload is NRO extended stats
    // before touching the queue, then derive the snapshot serial (provenance on
    // every delegation row) and the refresh salt (only for a `--refresh` run).
    let first_line = task_bin::cli::read_first_line(&stats_path)?;
    nro::validate_first_line(&first_line)?;
    let snapshot_serial = nro::serial_of(&first_line).map(str::to_string);
    let dedup_salt = if cli.refresh {
        Some(derive_source_serial(&first_line, &stats_path))
    } else {
        None
    };

    // Open the input first so a missing/unreadable file fails before we connect.
    let file = std::fs::File::open(&stats_path)?;
    // A larger buffer keeps the read-syscall count low over the ~57 MB stream.
    let reader = BufReader::with_capacity(256 * 1024, file);

    let db = Db::connect_from_env().await?;

    // Open the run row (and prune this task's old terminal runs) before the
    // gate, so a refused attempt is still visible on the dashboard.
    let run_id = taskrun::start(&db, "nro-enqueue", cli.keep_days).await?;

    // Per-registry idle gate: read each RIR dequeue worker's live state. Only
    // registries whose worker is idle are enqueued to; a still-draining RIR's
    // records are skipped so its queue never grows by a second snapshot. The
    // observed states are recorded in this run's detail whether or not we
    // proceed. `--force` enqueues to every registry regardless.
    let max_stale = Duration::from_secs(cli.dequeue_idle_max_secs);
    let mut allowed: HashSet<Registry> = HashSet::new();
    let mut states: Vec<(Registry, WorkerState)> = Vec::new();
    for registry in all_registries() {
        let state = match taskrun::worker_state(&db, &dequeue_task_for(&registry), max_stale).await
        {
            Ok(state) => state,
            Err(err) => {
                record_failure(&db, run_id, &stats_path, &err.to_string()).await;
                return Err(err.into());
            }
        };
        if state.idle || cli.force {
            allowed.insert(registry);
        }
        states.push((registry, state));
    }

    // Refuse only when nothing could be enqueued: not forced and no worker idle.
    if !cli.force && allowed.is_empty() {
        let busy: Vec<String> = states
            .iter()
            .filter(|(_, s)| !s.idle)
            .map(|(r, s)| format!("{r} ({})", s.description))
            .collect();
        let msg = format!(
            "no nro-dequeue worker is idle ({}); pass --force to enqueue anyway",
            busy.join(", ")
        );
        let detail = serde_json::json!({
            "gate": "refused",
            "source": stats_path.display().to_string(),
            "dequeue_states": states_json(&states),
        })
        .to_string();
        // Best-effort: a failed record must not mask the refusal.
        if let Err(err) = taskrun::finish(
            &db,
            run_id,
            task_runs::TaskRunStatus::Failed,
            &detail,
            Some(&msg),
        )
        .await
        {
            eprintln!("nro-enqueue: failed to record refusal: {err}");
        }
        return Err(msg.into());
    }

    let stats = match enqueue_stats(
        &db,
        reader,
        dedup_salt.as_deref(),
        snapshot_serial.as_deref(),
        cli.batch_size as usize,
        &allowed,
    )
    .await
    {
        Ok(stats) => stats,
        Err(err) => {
            record_failure(&db, run_id, &stats_path, &err.to_string()).await;
            return Err(err.into());
        }
    };

    let mode = match &dedup_salt {
        Some(salt) => format!("refresh: salt {salt}"),
        None => "content-addressed dedup".to_string(),
    };

    let detail = serde_json::json!({
        "enqueued": stats.enqueued,
        "deduped": stats.deduped,
        "skipped_serial": stats.skipped_serial,
        "skipped_summary": stats.skipped_summary,
        "skipped_iana": stats.skipped_iana,
        "skipped_busy": stats.skipped_busy,
        "networks_upserted": stats.networks_upserted,
        "asns_upserted": stats.asns_upserted,
        "snapshot_serial": snapshot_serial,
        "mode": mode,
        "source": stats_path.display().to_string(),
        "allowed_registries": allowed.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
        "dequeue_states": states_json(&states),
        "forced": cli.force,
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

    println!(
        "enqueued {} entries from {} [{mode}] (deduped {}, skipped {} serial + {} summary + {} iana + {} busy; stored {} networks + {} asn-ranges; {} registries idle)",
        stats.enqueued,
        stats_path.display(),
        stats.deduped,
        stats.skipped_serial,
        stats.skipped_summary,
        stats.skipped_iana,
        stats.skipped_busy,
        stats.networks_upserted,
        stats.asns_upserted,
        allowed.len(),
    );
    Ok(())
}

/// Render the per-registry dequeue worker states as a JSON object keyed by
/// registry handle (e.g. `{"arin": "idle (2s ago)", "apnic": "never run"}`).
fn states_json(states: &[(Registry, WorkerState)]) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (registry, state) in states {
        map.insert(
            registry.to_string(),
            serde_json::Value::String(state.description.clone()),
        );
    }
    serde_json::Value::Object(map)
}

/// Record a terminal `failed` run for a mid-pipeline error, best-effort.
///
/// Without this the run row would stay `running` forever (pruning never
/// touches live rows), poisoning the dashboard's "latest run" for the task.
/// A failure to record is logged, never propagated — it must not mask the
/// original error the caller is about to return.
async fn record_failure(db: &Db, run_id: i64, source: &Path, msg: &str) {
    let detail = serde_json::json!({ "source": source.display().to_string() }).to_string();
    if let Err(err) = taskrun::finish(
        db,
        run_id,
        task_runs::TaskRunStatus::Failed,
        &detail,
        Some(msg),
    )
    .await
    {
        eprintln!("nro-enqueue: failed to record failure: {err}");
    }
}

/// Derive the refresh salt from the NRO serial record (field 3 of the
/// `2|nro|<date>|<serial>|…` first line), falling back to the file name
/// plus its mtime so an in-place replaced file still yields a fresh salt.
fn derive_source_serial(first_line: &str, path: &Path) -> String {
    if let Some(serial) = nro::serial_of(first_line) {
        return serial.to_string();
    }
    // Fall back to the file name + mtime: a plain file-name fallback would keep
    // deduping unchanged lines when a file is replaced in place, silently
    // breaking the `--refresh` "re-queue every line" guarantee.
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string());
    let mtime = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(|t| t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())
        .unwrap_or(0);
    format!("{name}@{mtime}")
}

/// Resolve which stats file to read: the explicit `--stats-file`, or the
/// latest `<base>-<stamp>` file in the work directory.
fn resolve_stats_file(cli: &Cli) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(path) = &cli.stats_file {
        if !path.is_file() {
            return Err(NroError::NoStatsFile(path.clone()).into());
        }
        return Ok(path.clone());
    }

    let entries = std::fs::read_dir(&cli.work_dir)
        .map_err(|_| NroError::NoStatsFile(cli.work_dir.clone()))?;
    // Per-entry IO errors and non-UTF-8 file names are skipped during discovery.
    let names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    let latest = nro::latest_stats_file(names.iter().map(String::as_str), &cli.base_name)
        .ok_or_else(|| NroError::NoStatsFile(cli.work_dir.clone()))?;
    Ok(cli.work_dir.join(latest))
}
