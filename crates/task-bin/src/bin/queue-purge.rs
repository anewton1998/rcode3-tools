//! `queue-purge` — one-shot: delete queue jobs that are no longer active,
//! then exit.
//!
//! The `queue_jobs` table keeps every job through its whole lifecycle.
//! `pending` and `running` rows are **active** work — a `running` row whose
//! lease has lapsed is still reclaimable — so they are never touched. Only
//! terminal rows, `done` and `failed`, are "no longer active" and eligible
//! for removal, and only once they have been terminal for at least
//! `--keep-days` (measured by `updated_at`, set at the terminal
//! transition).
//!
//! Run periodically (the default crontab runs it daily) so the queue table
//! does not grow without bound. The delete is batched, so a large backlog
//! never pins a long transaction.
//!
//! A database is required: the delete *is* the run's output, so a missing
//! `DATABASE_URL` fails rather than silently doing nothing. Connection
//! settings come from the shared [`DbArgs`] (clap flag → real env → `.env`
//! file → built-in default), exactly like the other task binaries.
//!
//! Flags read from the environment too (clap `env`, after `.env` loads):
//! CLI → real env → `.env` → default, and a blank value is a startup error,
//! not a silent fallback. Producer vars are `QUEUE_PURGE_*`.

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use db::{Db, queue, task_runs};
use task_bin::cli::{DbArgs, parse_bounded, parse_nonempty};
use task_bin::taskrun;

/// The `task_runs` task name this binary records under.
const TASK_NAME: &str = "queue-purge";
/// Default terminal-job retention (days): a week of history is enough to
/// debug a bad run without letting the table grow forever.
const DEFAULT_KEEP_DAYS: u64 = 7;
/// Default rows deleted per batch.
const DEFAULT_BATCH_SIZE: u64 = 5_000;
/// Upper bound on the retention window (10 years), so a typo cannot mean
/// "keep forever" or overflow the seconds conversion.
const MAX_KEEP_DAYS: u64 = 3_650;
/// Upper bound on the per-batch delete size.
const MAX_BATCH_SIZE: u64 = 100_000;
/// Seconds in a day, for turning `--keep-days` into a [`Duration`].
const SECS_PER_DAY: u64 = 86_400;

/// Delete terminal (done/failed) queue jobs older than a retention window.
#[derive(Debug, Parser)]
#[command(
    name = "queue-purge",
    version,
    about = "Delete terminal (done/failed) queue jobs older than a retention window"
)]
struct Cli {
    /// Days a job must have been terminal (done/failed) before it is purged.
    /// Also bounds this task's own `task_runs` history: older terminal runs
    /// are pruned at startup, matching the other task binaries.
    /// Env: `QUEUE_PURGE_KEEP_DAYS` (1..=3650).
    #[arg(
        long,
        env = "QUEUE_PURGE_KEEP_DAYS",
        default_value_t = DEFAULT_KEEP_DAYS,
        value_parser = parse_keep_days
    )]
    keep_days: u64,

    /// Rows deleted per batch; the sweep loops until a pass removes none, so
    /// a large backlog never pins a long transaction.
    /// Env: `QUEUE_PURGE_BATCH_SIZE` (1..=100000).
    #[arg(
        long,
        env = "QUEUE_PURGE_BATCH_SIZE",
        default_value_t = DEFAULT_BATCH_SIZE,
        value_parser = parse_batch_size
    )]
    batch_size: u64,

    /// Restrict the purge to one queue topic (e.g. `nro-delegations/arin`).
    /// Unset → every topic.
    /// Env: `QUEUE_PURGE_TOPIC` (a blank value is rejected).
    #[arg(long, env = "QUEUE_PURGE_TOPIC", value_parser = parse_nonempty)]
    topic: Option<String>,

    /// Report how many rows would be deleted without deleting anything.
    /// Env: `QUEUE_PURGE_DRY_RUN` (`true`/`false`).
    #[arg(long, env = "QUEUE_PURGE_DRY_RUN")]
    dry_run: bool,

    /// Database connection settings (shared across the task binaries).
    /// This binary requires a database, so `--database-url` / `DATABASE_URL`
    /// must be set.
    #[command(flatten)]
    db_args: DbArgs,
}

/// clap value parser for `--keep-days` / `QUEUE_PURGE_KEEP_DAYS`.
fn parse_keep_days(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(MAX_KEEP_DAYS))
}

/// clap value parser for `--batch-size` / `QUEUE_PURGE_BATCH_SIZE`.
fn parse_batch_size(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(MAX_BATCH_SIZE))
}

#[tokio::main]
async fn main() -> ExitCode {
    // Load `.env` before clap reads the environment so the `QUEUE_PURGE_*`
    // vars reach the `env` feature. Best-effort: a missing `.env` is normal
    // in production, where real env vars are injected instead.
    let _ = dotenvy::dotenv();

    // Structured logging so the `db` crate's connect/migrate tracing is
    // visible; default to `info` when `RUST_LOG` is unset.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("queue-purge: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Resolve the database, open the run row, purge (or count, in dry-run),
/// and report the outcome in `task_runs`.
async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let db_config = cli
        .db_args
        .to_db_config()
        .ok_or("DATABASE_URL is required (set --database-url or the DATABASE_URL env var)")?;
    let db = Db::connect(&db_config).await?;

    // Open the run row (and prune this task's old terminal runs) before the
    // sweep, so a failed purge is still visible on the dashboard.
    let run_id = taskrun::start(&db, TASK_NAME, cli.keep_days).await?;

    let topic = cli.topic.as_deref();
    let older_than = Duration::from_secs(cli.keep_days.saturating_mul(SECS_PER_DAY));

    // The run's configuration, recorded on both the success and failure paths
    // so a failed run still shows on the dashboard what it was asked to do.
    let mut detail = serde_json::Map::new();
    detail.insert("dry_run".into(), serde_json::json!(cli.dry_run));
    detail.insert("keep_days".into(), serde_json::json!(cli.keep_days));
    detail.insert("batch_size".into(), serde_json::json!(cli.batch_size));
    detail.insert("topic".into(), serde_json::json!(topic));

    // Dry-run counts what matches; a real run deletes it in batches.
    let count = if cli.dry_run {
        queue::count_terminal(&db, older_than, topic).await
    } else {
        queue::purge_terminal(&db, older_than, cli.batch_size, topic).await
    };

    let count = match count {
        Ok(count) => count,
        Err(err) => {
            // Best-effort: record the failure (with its config context) without
            // masking the error we are about to return.
            let detail = serde_json::Value::Object(detail).to_string();
            if let Err(finish_err) = taskrun::finish(
                &db,
                run_id,
                task_runs::TaskRunStatus::Failed,
                &detail,
                Some(&err.to_string()),
            )
            .await
            {
                eprintln!("queue-purge: failed to record failure: {finish_err}");
            }
            return Err(err.into());
        }
    };

    let verb = if cli.dry_run {
        detail.insert("would_delete".into(), serde_json::json!(count));
        "would be deleted"
    } else {
        detail.insert("deleted".into(), serde_json::json!(count));
        "deleted"
    };
    let detail = serde_json::Value::Object(detail).to_string();

    taskrun::finish(
        &db,
        run_id,
        task_runs::TaskRunStatus::Completed,
        &detail,
        None,
    )
    .await?;

    let scope = topic.map(|t| format!(" in topic {t}")).unwrap_or_default();
    println!(
        "queue-purge: {count} terminal job(s) older than {} day(s){scope} {verb}",
        cli.keep_days
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every env var this binary reads through clap's `env` feature: its own
    /// `QUEUE_PURGE_*` vars, the shared `DATABASE_URL`, and the `DB_*` pool
    /// knobs the flattened `DbArgs` reads. All are cleared so an out-of-range
    /// ambient value (or a leak from another test) can't make every parse in
    /// this module fail spuriously.
    const ENV_KEYS: [&str; 10] = [
        "QUEUE_PURGE_KEEP_DAYS",
        "QUEUE_PURGE_BATCH_SIZE",
        "QUEUE_PURGE_TOPIC",
        "QUEUE_PURGE_DRY_RUN",
        "DATABASE_URL",
        "DB_MAX_CONNECTIONS",
        "DB_MIN_CONNECTIONS",
        "DB_ACQUIRE_TIMEOUT_SECS",
        "DB_IDLE_TIMEOUT_SECS",
        "DB_MAX_LIFETIME_SECS",
    ];

    /// Clear every env var this binary reads. Each env-touching test calls
    /// this first (via `set_env` or directly) so a panicking test's
    /// leftovers can't leak forward.
    fn clear_env() {
        for key in ENV_KEYS {
            // SAFETY: the rule for this module is that every test that reads
            // or mutates the environment carries `#[serial(env)]`, so no two
            // env-touching tests run concurrently and no other thread reads
            // the environment while these mutations run.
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
    fn built_in_defaults_apply_when_env_unset() {
        // GIVEN no env and no flags
        clear_env();
        // WHEN parsing
        let cli = Cli::try_parse_from(["queue-purge"]).expect("parse");
        // THEN the built-in defaults hold
        assert_eq!(cli.keep_days, DEFAULT_KEEP_DAYS);
        assert_eq!(cli.batch_size, DEFAULT_BATCH_SIZE);
        assert_eq!(cli.topic, None);
        assert!(!cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn env_supplies_every_flag_when_no_flags_given() {
        // GIVEN the producer env vars set and no CLI flags
        set_env(&[
            ("QUEUE_PURGE_KEEP_DAYS", "14"),
            ("QUEUE_PURGE_BATCH_SIZE", "1000"),
            ("QUEUE_PURGE_TOPIC", "nro-delegations/arin"),
            ("QUEUE_PURGE_DRY_RUN", "true"),
        ]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["queue-purge"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.keep_days, 14);
        assert_eq!(cli.batch_size, 1000);
        assert_eq!(cli.topic.as_deref(), Some("nro-delegations/arin"));
        assert!(cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN env values and conflicting CLI flags
        set_env(&[
            ("QUEUE_PURGE_KEEP_DAYS", "14"),
            ("QUEUE_PURGE_BATCH_SIZE", "1000"),
            ("QUEUE_PURGE_TOPIC", "env-topic"),
            ("QUEUE_PURGE_DRY_RUN", "true"),
        ]);
        // WHEN parsing with explicit flags
        let cli = Cli::try_parse_from([
            "queue-purge",
            "--keep-days",
            "3",
            "--batch-size",
            "250",
            "--topic",
            "cli-topic",
        ])
        .expect("parse");
        // THEN the CLI wins (clap's env precedence); dry-run stays from env
        assert_eq!(cli.keep_days, 3);
        assert_eq!(cli.batch_size, 250);
        assert_eq!(cli.topic.as_deref(), Some("cli-topic"));
        assert!(cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn dry_run_flag_turns_it_on_without_env() {
        // GIVEN no dry-run env
        clear_env();
        // WHEN the flag is passed
        let cli = Cli::try_parse_from(["queue-purge", "--dry-run"]).expect("parse");
        // THEN dry-run is on
        assert!(cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn bool_env_parses_true_and_false() {
        // GIVEN the textual boolean env value `false` (clap's bool parser
        // accepts only `true` / `false` for an env-sourced flag)
        set_env(&[("QUEUE_PURGE_DRY_RUN", "false")]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["queue-purge"]).expect("parse");
        // THEN it maps to off
        assert!(!cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn padded_env_values_are_trimmed() {
        // GIVEN padded env values (clap does not trim env)
        set_env(&[
            ("QUEUE_PURGE_KEEP_DAYS", " 21 "),
            ("QUEUE_PURGE_TOPIC", "  nro-delegations/ripencc  "),
        ]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["queue-purge"]).expect("parse");
        // THEN the parsers trim the padding
        assert_eq!(cli.keep_days, 21);
        assert_eq!(cli.topic.as_deref(), Some("nro-delegations/ripencc"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_keep_days_env_is_rejected() {
        // GIVEN a blank QUEUE_PURGE_KEEP_DAYS (a forgotten value)
        set_env(&[("QUEUE_PURGE_KEEP_DAYS", "   ")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["queue-purge"]).expect_err("blank keep-days must fail");
        // THEN it is an explicit validation error, not a silent default
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_topic_env_is_rejected() {
        // GIVEN a blank QUEUE_PURGE_TOPIC
        set_env(&[("QUEUE_PURGE_TOPIC", "")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["queue-purge"]).expect_err("blank topic must fail");
        // THEN it is rejected rather than silently treated as "all topics"
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn out_of_range_keep_days_env_is_rejected() {
        // GIVEN a keep-days above the maximum
        set_env(&[("QUEUE_PURGE_KEEP_DAYS", "99999")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["queue-purge"]).expect_err("over max keep-days must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("above maximum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn zero_batch_size_env_is_rejected() {
        // GIVEN a zero batch size
        set_env(&[("QUEUE_PURGE_BATCH_SIZE", "0")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["queue-purge"]).expect_err("zero batch size must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("below minimum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn missing_database_url_leaves_no_db_config() {
        // GIVEN no connection string anywhere
        clear_env();
        let cli = Cli::try_parse_from(["queue-purge"]).expect("parse");
        // THEN there is no db config — the required-database check in `run`
        // treats this as fatal (the message itself is covered in `cli.rs`)
        assert!(cli.db_args.to_db_config().is_none());
    }

    #[test]
    #[serial_test::serial(env)]
    fn database_url_is_resolved_from_the_shared_db_args() {
        // GIVEN a connection string via the shared DbArgs env
        set_env(&[("DATABASE_URL", "postgres://h/db")]);
        let cli = Cli::try_parse_from(["queue-purge"]).expect("parse");
        // WHEN the run resolves its database
        let config = cli.db_args.to_db_config().expect("db config");
        // THEN it comes from the shared flags, unchanged
        assert_eq!(config.url, "postgres://h/db");
    }
}
