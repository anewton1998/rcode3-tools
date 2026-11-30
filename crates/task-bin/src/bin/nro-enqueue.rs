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
//! **Every flag is also readable from the environment** (clap's `env` feature,
//! after a local `.env` is loaded via `dotenvy`), so precedence is
//! CLI flag → real env → `.env` file → built-in default. The work directory,
//! base name and run-retention are shared with the producer and the other task
//! binaries (`NRO_WORK_DIR`, `NRO_BASE_NAME`, `NRO_KEEP_DAYS`); the rest are
//! enqueue-specific (`NRO_ENQUEUE_*`). A blank value for a numeric flag is an
//! explicit startup error rather than a silent fallback — unset the variable to
//! use the default. The boolean flags (`--refresh`, `--force`) take `true` /
//! `false` from the environment; a blank value there is rejected too.
//!
//! The record classification lives in `task_bin::nro` and the whole DB-backed
//! pipeline — file resolution, the idle gate and the enqueue — in
//! `task_bin::nro_queue`; this binary is a thin clap CLI that loads `.env`,
//! parses the flags into an [`EnqueueConfig`], opens the `task_runs` row and
//! reports the resulting [`EnqueueReport`].

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use db::{Db, results::Registry, task_runs};
use task_bin::nro::NRO_BASE_NAME;
use task_bin::nro_queue::{self, EnqueueConfig};
use task_bin::taskrun::{self, WorkerState};

/// Default number of entries buffered per insert batch (one flush per batch).
const DEFAULT_BATCH_SIZE: usize = 1000;
/// Default staleness ceiling for a dequeue worker's heartbeat. Comfortably
/// larger than the dequeue's default 30 s idle poll so a healthy idle worker
/// always passes, while a crashed one goes stale.
const DEFAULT_DEQUEUE_IDLE_MAX_SECS: u64 = 120;

/// Enqueue the latest NRO extended-stats file into the Postgres job queue.
#[derive(Debug, Parser)]
#[command(name = "nro-enqueue", version, about)]
struct Cli {
    /// Work directory that holds the timestamped stats files.
    /// Shared with `nro-extended-stats` via `NRO_WORK_DIR`.
    #[arg(long, env = "NRO_WORK_DIR", default_value = "work")]
    work_dir: PathBuf,

    /// Base name used to discover the latest stats file in the work directory.
    /// Shared with `nro-extended-stats` via `NRO_BASE_NAME`.
    #[arg(long, env = "NRO_BASE_NAME", default_value = NRO_BASE_NAME)]
    base_name: String,

    /// Explicit stats file to read instead of auto-discovering the latest.
    #[arg(long, env = "NRO_ENQUEUE_STATS_FILE")]
    stats_file: Option<PathBuf>,

    /// Force a full refresh: salt the per-row dedup key with the file's NRO
    /// serial so every line of this snapshot re-enqueues, even records already
    /// queued from earlier files. Without it, dedup is content-addressed and
    /// only new or changed records insert.
    #[arg(long, env = "NRO_ENQUEUE_REFRESH")]
    refresh: bool,

    /// Number of entries buffered per insert batch.
    #[arg(
        long,
        env = "NRO_ENQUEUE_BATCH_SIZE",
        default_value_t = DEFAULT_BATCH_SIZE,
        value_parser = parse_batch_size
    )]
    batch_size: usize,

    /// Skip the per-registry idle gate and enqueue to every registry even if its
    /// `nro-dequeue` worker has not drained. Without it, records for a registry
    /// whose worker is not idle are skipped, and the run refuses (exits
    /// non-zero) only if no registry's worker is idle.
    #[arg(long, env = "NRO_ENQUEUE_FORCE")]
    force: bool,

    /// How stale (seconds) the dequeue worker's heartbeat may be and still
    /// count as idle. A heartbeat older than this means the worker died rather
    /// than went idle.
    #[arg(
        long,
        env = "NRO_ENQUEUE_DEQUEUE_IDLE_MAX_SECS",
        default_value_t = DEFAULT_DEQUEUE_IDLE_MAX_SECS,
        value_parser = parse_dequeue_idle_max_secs
    )]
    dequeue_idle_max_secs: u64,

    /// Days of this task's own completed/failed run history to keep; older
    /// terminal runs are pruned at startup. Live runs are never touched.
    /// Shared across the task binaries via `NRO_KEEP_DAYS`.
    #[arg(
        long,
        env = "NRO_KEEP_DAYS",
        default_value_t = taskrun::DEFAULT_KEEP_DAYS,
        value_parser = parse_keep_days
    )]
    keep_days: u64,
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

/// Parse a numeric flag bounded to `min..=max` (open-ended when `max` is
/// `None`), trimming surrounding whitespace and rejecting a blank value.
///
/// Surrounding whitespace is trimmed so padded env values (`" 500 "`) behave
/// like CLI values — but an *empty* (or whitespace-only) value is an explicit
/// error, never a silent fallback to a default: a blank `NRO_ENQUEUE_BATCH_SIZE=`
/// is a configuration mistake and must surface as one.
fn parse_bounded<T>(raw: &str, min: T, max: Option<T>) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + Copy + std::fmt::Display,
{
    if raw.trim().is_empty() {
        return Err("empty value (unset the variable or provide a number)".into());
    }
    let v: T = raw
        .trim()
        .parse()
        .map_err(|_| format!("not a valid integer: {raw:?}"))?;
    if v < min {
        return Err(format!("below minimum {min}: {v}"));
    }
    if let Some(max) = max
        && v > max
    {
        return Err(format!("above maximum {max}: {v}"));
    }
    Ok(v)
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
    let db = Db::connect_from_env().await?;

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
        "skipped_busy": report.stats.skipped_busy,
        "networks_upserted": report.stats.networks_upserted,
        "asns_upserted": report.stats.asns_upserted,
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
        "enqueued {} entries from {} [{}] (deduped {}, skipped {} serial + {} summary + {} iana + {} busy; stored {} networks + {} asn-ranges; {} registries idle)",
        report.stats.enqueued,
        report.source.display(),
        report.mode,
        report.stats.deduped,
        report.stats.skipped_serial,
        report.stats.skipped_summary,
        report.stats.skipped_iana,
        report.stats.skipped_busy,
        report.stats.networks_upserted,
        report.stats.asns_upserted,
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
