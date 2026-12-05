//! `nro-enqueue` — read the latest NRO extended-stats snapshot (or an explicit
//! `--stats-file`) and enqueue each per-RIR IP delegation record into the
//! durable queue (`nro-delegations/<registry>`); serial, summary, IANA-reserved
//! and AS-number lines are skipped. Queue only: the producer
//! `nro-extended-stats` populates the reference tables.
//!
//! AS-number (`asn`/`autnum`) records are never queued: they are not IP
//! resources, so the dequeue worker has no RDAP query to make for them. They
//! are still persisted — by the producer, into `nro_asn_allocations`.
//!
//! Dedup is content-addressed (unchanged records never re-queue); `--refresh`
//! salts the key with the file's NRO serial to re-queue every IP delegation of
//! the snapshot, idempotent per serial.
//!
//! Idle gate: enqueue only to registries whose `nro-dequeue` worker reports
//! `idle` (heartbeat within `--dequeue-idle-max-secs`); skip busy ones, refuse
//! (non-zero) only if none is idle. `--force` enqueues everywhere.
//!
//! Every flag is env-readable (CLI → env → `.env` → default); a blank value is a
//! startup error. `--dequeue-idle-max-secs` must exceed the dequeue
//! `--idle-poll-secs`. The gate is check-then-insert (single enqueuer).
//! Pipeline: `task_bin::nro_queue`; classifiers: `task_bin::nro`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use db::{Db, results::Registry, task_runs};
use task_bin::cli::{DbArgs, parse_bounded};
use task_bin::nro::NRO_BASE_NAME;
use task_bin::nro_queue::{self, EnqueueConfig};
use task_bin::taskrun::{self, WorkerState};

/// Default entries buffered per insert batch (one flush per batch).
const DEFAULT_BATCH_SIZE: usize = 1000;
/// Default heartbeat staleness ceiling for a dequeue worker to still count as idle.
const DEFAULT_DEQUEUE_IDLE_MAX_SECS: u64 = 120;

/// Enqueue the latest NRO extended-stats file into the Postgres job queue.
#[derive(Debug, Parser)]
#[command(name = "nro-enqueue", version, about)]
struct Cli {
    /// Work directory holding the timestamped stats files (shared via `NRO_WORK_DIR`).
    #[arg(long, env = "NRO_WORK_DIR", default_value = "work")]
    work_dir: PathBuf,

    /// Base name to discover the latest stats file by (shared via `NRO_BASE_NAME`).
    #[arg(long, env = "NRO_BASE_NAME", default_value = NRO_BASE_NAME)]
    base_name: String,

    /// Explicit stats file instead of auto-discovering the latest.
    #[arg(long, env = "NRO_ENQUEUE_STATS_FILE")]
    stats_file: Option<PathBuf>,

    /// Full refresh: salt the dedup key with the NRO serial so every IP
    /// delegation re-enqueues (skipped record kinds never do).
    #[arg(long, env = "NRO_ENQUEUE_REFRESH")]
    refresh: bool,

    /// Entries buffered per insert batch.
    #[arg(
        long,
        env = "NRO_ENQUEUE_BATCH_SIZE",
        default_value_t = DEFAULT_BATCH_SIZE,
        value_parser = parse_batch_size
    )]
    batch_size: usize,

    /// Skip the idle gate and enqueue to every registry regardless of worker state.
    #[arg(long, env = "NRO_ENQUEUE_FORCE")]
    force: bool,

    /// Max heartbeat staleness (seconds) for a dequeue worker to still count as idle.
    #[arg(
        long,
        env = "NRO_ENQUEUE_DEQUEUE_IDLE_MAX_SECS",
        default_value_t = DEFAULT_DEQUEUE_IDLE_MAX_SECS,
        value_parser = parse_dequeue_idle_max_secs
    )]
    dequeue_idle_max_secs: u64,

    /// Days of this task's terminal run history to keep (shared via `NRO_KEEP_DAYS`).
    #[arg(
        long,
        env = "NRO_KEEP_DAYS",
        default_value_t = taskrun::DEFAULT_KEEP_DAYS,
        value_parser = parse_keep_days
    )]
    keep_days: u64,

    /// Database connection settings (shared across the task binaries; required).
    #[command(flatten)]
    db_args: DbArgs,
}

impl Cli {
    /// Bundle every parsed flag into the library's run configuration.
    fn to_config(&self) -> EnqueueConfig {
        EnqueueConfig {
            work_dir: self.work_dir.clone(),
            base_name: self.base_name.clone(),
            stats_file: self.stats_file.clone(),
            refresh: self.refresh,
            batch_size: self.batch_size,
            force: self.force,
            dequeue_idle_max_secs: self.dequeue_idle_max_secs,
            keep_days: self.keep_days,
        }
    }
}

/// clap value parser for `--batch-size` / `NRO_ENQUEUE_BATCH_SIZE`.
fn parse_batch_size(raw: &str) -> Result<usize, String> {
    parse_bounded(raw, 1usize, Some(1_000_000))
}

/// clap value parser for `--dequeue-idle-max-secs` /
/// `NRO_ENQUEUE_DEQUEUE_IDLE_MAX_SECS`.
fn parse_dequeue_idle_max_secs(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(86_400))
}

/// clap value parser for `--keep-days` / `NRO_KEEP_DAYS` (open-ended upper).
fn parse_keep_days(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, None)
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
    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nro-enqueue: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Connect the database, open the run row, drive the enqueue pipeline and
/// report the outcome.
async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let config = cli.to_config();
    // The connection settings come from the CLI's shared `DbArgs` (clap flag →
    // env → default); this binary cannot run without a database.
    let db_config = cli
        .db_args
        .to_db_config()
        .ok_or("DATABASE_URL is required (set --database-url or the DATABASE_URL env var)")?;
    let db = Db::connect(&db_config).await?;

    // Open the run row (and prune this task's old terminal runs) before the
    // pipeline, so a refused or failed attempt is still visible on the dashboard.
    let run_id = taskrun::start(&db, "nro-enqueue", config.keep_days).await?;

    let report = match nro_queue::run(&db, &config).await {
        Ok(report) => report,
        Err(err) => {
            let source = config
                .stats_file
                .as_deref()
                .unwrap_or(config.work_dir.as_path());
            record_failure(&db, run_id, source, &err.to_string()).await;
            return Err(err.into());
        }
    };

    // Gate refusal: nothing could be enqueued (no registry idle, not forced).
    // Record a failed run carrying the observed states, then exit non-zero.
    if report.refused {
        let busy: Vec<String> = report
            .dequeue_states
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
            "source": report.source.display().to_string(),
            "dequeue_states": states_json(&report.dequeue_states),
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

    let detail = serde_json::json!({
        "enqueued": report.stats.enqueued,
        "deduped": report.stats.deduped,
        "skipped_serial": report.stats.skipped_serial,
        "skipped_summary": report.stats.skipped_summary,
        "skipped_iana": report.stats.skipped_iana,
        "skipped_asn": report.stats.skipped_asn,
        "skipped_busy": report.stats.skipped_busy,
        "snapshot_serial": report.snapshot_serial,
        "mode": report.mode,
        "source": report.source.display().to_string(),
        "allowed_registries": report.allowed.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
        "dequeue_states": states_json(&report.dequeue_states),
        "forced": report.forced,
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
        "enqueued {} entries from {} [{}] (deduped {}, skipped {} serial + {} summary + {} iana + {} asn + {} busy; {} registries idle)",
        report.stats.enqueued,
        report.source.display(),
        report.mode,
        report.stats.deduped,
        report.stats.skipped_serial,
        report.stats.skipped_summary,
        report.stats.skipped_iana,
        report.stats.skipped_asn,
        report.stats.skipped_busy,
        report.allowed.len(),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every env var the CLI reads through clap's `env` feature.
    const ENV_KEYS: [&str; 8] = [
        "NRO_WORK_DIR",
        "NRO_BASE_NAME",
        "NRO_ENQUEUE_STATS_FILE",
        "NRO_ENQUEUE_REFRESH",
        "NRO_ENQUEUE_BATCH_SIZE",
        "NRO_ENQUEUE_FORCE",
        "NRO_ENQUEUE_DEQUEUE_IDLE_MAX_SECS",
        "NRO_KEEP_DAYS",
    ];

    /// Clear every enqueue env var. Each env-touching test calls this first (via
    /// `set_env` or directly) so a panicking test's leftovers can't leak forward.
    fn clear_env() {
        for key in ENV_KEYS {
            // SAFETY: the rule for this module is that every test that reads or
            // mutates the environment carries `#[serial(env)]`, so no two
            // env-touching tests run concurrently and no other thread reads the
            // environment while these mutations run.
            unsafe { std::env::remove_var(key) };
        }
    }

    fn set_env(pairs: &[(&str, &str)]) {
        clear_env();
        for (key, value) in pairs {
            // SAFETY: see `clear_env` — all env mutation happens under the
            // `#[serial(env)]` key.
            unsafe { std::env::set_var(key, value) };
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn env_supplies_values_when_no_flags_given() {
        // GIVEN the env vars set and no CLI flags
        set_env(&[
            ("NRO_WORK_DIR", "/tmp/nro-work"),
            ("NRO_BASE_NAME", "custom-stats"),
            ("NRO_ENQUEUE_BATCH_SIZE", "250"),
            ("NRO_ENQUEUE_DEQUEUE_IDLE_MAX_SECS", "60"),
            ("NRO_KEEP_DAYS", "7"),
            ("NRO_ENQUEUE_REFRESH", "true"),
            ("NRO_ENQUEUE_FORCE", "true"),
        ]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["nro-enqueue"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.work_dir, PathBuf::from("/tmp/nro-work"));
        assert_eq!(cli.base_name, "custom-stats");
        assert_eq!(cli.batch_size, 250);
        assert_eq!(cli.dequeue_idle_max_secs, 60);
        assert_eq!(cli.keep_days, 7);
        assert!(cli.refresh);
        assert!(cli.force);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN env values and conflicting CLI flags
        set_env(&[("NRO_ENQUEUE_BATCH_SIZE", "250"), ("NRO_KEEP_DAYS", "7")]);
        // WHEN parsing with explicit flags
        let cli = Cli::try_parse_from(["nro-enqueue", "--batch-size", "999", "--keep-days", "3"])
            .expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.batch_size, 999);
        assert_eq!(cli.keep_days, 3);
    }

    #[test]
    #[serial_test::serial(env)]
    fn built_in_defaults_apply_when_env_unset() {
        // GIVEN no env and no flags
        clear_env();
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-enqueue"]).expect("parse");
        // THEN the built-in defaults hold
        assert_eq!(cli.work_dir, PathBuf::from("work"));
        assert_eq!(cli.base_name, NRO_BASE_NAME);
        assert_eq!(cli.batch_size, DEFAULT_BATCH_SIZE);
        assert_eq!(cli.dequeue_idle_max_secs, DEFAULT_DEQUEUE_IDLE_MAX_SECS);
        assert_eq!(cli.keep_days, taskrun::DEFAULT_KEEP_DAYS);
        assert!(!cli.refresh);
        assert!(!cli.force);
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_numeric_env_is_rejected() {
        // GIVEN a blank NRO_ENQUEUE_BATCH_SIZE (a forgotten value in an env file)
        set_env(&[("NRO_ENQUEUE_BATCH_SIZE", "")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-enqueue"]).expect_err("blank must fail");
        // THEN it is an explicit validation error, not a silent fallback
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn padded_numeric_env_is_trimmed() {
        // GIVEN a padded NRO_ENQUEUE_BATCH_SIZE (clap does not trim env values)
        set_env(&[("NRO_ENQUEUE_BATCH_SIZE", " 500 ")]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-enqueue"]).expect("parse");
        // THEN the parser trims the padding
        assert_eq!(cli.batch_size, 500);
    }

    #[test]
    #[serial_test::serial(env)]
    fn out_of_range_numeric_env_is_rejected() {
        // GIVEN an over-max NRO_ENQUEUE_BATCH_SIZE
        set_env(&[("NRO_ENQUEUE_BATCH_SIZE", "2000000")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-enqueue"]).expect_err("over max must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("above maximum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn bool_env_parses_true_and_false() {
        // GIVEN the textual boolean env values (clap's bool parser accepts only
        // `true` / `false` for an env-sourced flag)
        set_env(&[
            ("NRO_ENQUEUE_REFRESH", "true"),
            ("NRO_ENQUEUE_FORCE", "false"),
        ]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-enqueue"]).expect("parse");
        // THEN they map as expected
        assert!(cli.refresh);
        assert!(!cli.force);

        // GIVEN the opposite assignment
        set_env(&[
            ("NRO_ENQUEUE_REFRESH", "false"),
            ("NRO_ENQUEUE_FORCE", "true"),
        ]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-enqueue"]).expect("parse");
        // THEN the flags flip accordingly
        assert!(!cli.refresh);
        assert!(cli.force);
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_bool_env_is_rejected() {
        // GIVEN a blank NRO_ENQUEUE_REFRESH
        set_env(&[("NRO_ENQUEUE_REFRESH", "")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-enqueue"]).expect_err("blank bool must fail");
        // THEN clap rejects the empty value rather than treating it as false
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    #[serial_test::serial(env)]
    fn to_config_carries_every_parsed_value() {
        // GIVEN a fully-specified CLI
        clear_env();
        let cli = Cli::try_parse_from([
            "nro-enqueue",
            "--work-dir",
            "/w",
            "--base-name",
            "b",
            "--stats-file",
            "/w/b-1",
            "--refresh",
            "--batch-size",
            "42",
            "--force",
            "--dequeue-idle-max-secs",
            "90",
            "--keep-days",
            "5",
        ])
        .expect("parse");
        // WHEN converted to the library config
        let config = cli.to_config();
        // THEN every parsed value is carried across
        assert_eq!(config.work_dir, PathBuf::from("/w"));
        assert_eq!(config.base_name, "b");
        assert_eq!(config.stats_file, Some(PathBuf::from("/w/b-1")));
        assert!(config.refresh);
        assert_eq!(config.batch_size, 42);
        assert!(config.force);
        assert_eq!(config.dequeue_idle_max_secs, 90);
        assert_eq!(config.keep_days, 5);
    }
}
