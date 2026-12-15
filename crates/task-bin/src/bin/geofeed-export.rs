//! `geofeed-export` — one-shot: write every distinct `contained` geofeed
//! entry to a dated RFC 8805 CSV in the export directory, prune dated
//! files past the retention window, and exit. The daily artifact the
//! Geofeeds app serves under `/geofeeds/files/`.
//!
//! Commentary: `crates/task-bin/src/README.md#binaries`.

use std::path::PathBuf;
use std::process::ExitCode;

use chrono::Utc;
use clap::Parser;
use db::{Db, task_runs};
use task_bin::cli::{DbArgs, parse_bounded, parse_nonempty};
use task_bin::geofeed_export::{self, ExportConfig, ExportReport};
use task_bin::taskrun;

/// The `task_runs` task name this binary records under.
const TASK_NAME: &str = "geofeed-export";
/// Upper bound on the retention window.
const MAX_KEEP_DAYS: u64 = 3650;
/// Upper bound on the keyset page size.
const MAX_PAGE_SIZE: i64 = 100_000;

/// Export all contained geofeed entries to a dated RFC 8805 CSV and prune
/// old exports.
#[derive(Debug, Parser)]
#[command(
    name = "geofeed-export",
    version,
    about = "Export all contained geofeed entries to a dated RFC 8805 CSV"
)]
struct Cli {
    /// Directory the dated CSV is written into (created if absent).
    /// Env: `GEOFEED_EXPORT_DIR` (a blank value is rejected).
    #[arg(long, env = "GEOFEED_EXPORT_DIR", value_parser = parse_nonempty)]
    out_dir: String,

    /// Days of dated files to keep (including the newest); older ones are
    /// pruned after the new file commits.
    /// Env: `GEOFEED_EXPORT_KEEP_DAYS` (1..=3650).
    #[arg(
        long,
        env = "GEOFEED_EXPORT_KEEP_DAYS",
        default_value_t = geofeed_export::DEFAULT_KEEP_DAYS,
        value_parser = parse_keep_days
    )]
    keep_days: u64,

    /// Keyset page size for the contained-set read.
    /// Env: `GEOFEED_EXPORT_PAGE_SIZE` (1..=100000).
    #[arg(
        long,
        env = "GEOFEED_EXPORT_PAGE_SIZE",
        default_value_t = geofeed_export::DEFAULT_PAGE_SIZE,
        value_parser = parse_page_size
    )]
    page_size: i64,

    /// Count the export without creating, writing or pruning anything.
    /// Env: `GEOFEED_EXPORT_DRY_RUN` (`true`/`false`).
    #[arg(long, env = "GEOFEED_EXPORT_DRY_RUN")]
    dry_run: bool,

    /// Replace today's file if it is already committed. Without it a run
    /// that finds today's file does nothing, because the app serves these
    /// URLs `immutable` and a rewritten file would leave caches stale.
    /// Env: `GEOFEED_EXPORT_FORCE` (`true`/`false`).
    #[arg(long, env = "GEOFEED_EXPORT_FORCE")]
    force: bool,

    /// Database connection settings (shared across the task binaries).
    /// This binary requires a database, so `--database-url` / `DATABASE_URL`
    /// must be set.
    #[command(flatten)]
    db_args: DbArgs,
}

/// clap value parser for `--keep-days` / `GEOFEED_EXPORT_KEEP_DAYS`.
fn parse_keep_days(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(MAX_KEEP_DAYS))
}

/// clap value parser for `--page-size` / `GEOFEED_EXPORT_PAGE_SIZE`.
fn parse_page_size(raw: &str) -> Result<i64, String> {
    parse_bounded(raw, 1i64, Some(MAX_PAGE_SIZE))
}

#[tokio::main]
async fn main() -> ExitCode {
    // Load `.env` before clap reads the environment so the
    // `GEOFEED_EXPORT_*` vars reach the `env` feature. Best-effort: a
    // missing `.env` is normal in production, where real env vars are
    // injected instead.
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
            eprintln!("geofeed-export: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Resolve the database, open the run row, export (or count, in dry-run),
/// and report the outcome in `task_runs`.
async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let db_config = cli
        .db_args
        .to_db_config()
        .ok_or("DATABASE_URL is required (set --database-url or the DATABASE_URL env var)")?;
    let db = Db::connect(&db_config).await?;

    // Open the run row (and prune this task's old terminal runs) before the
    // export, so a failed run is still visible on the dashboard.
    let run_id = taskrun::start(&db, TASK_NAME, taskrun::DEFAULT_KEEP_DAYS).await?;

    let config = ExportConfig {
        out_dir: PathBuf::from(&cli.out_dir),
        keep_days: cli.keep_days,
        page_size: cli.page_size,
        dry_run: cli.dry_run,
        force: cli.force,
    };

    let report = match geofeed_export::run_export(&db, &config, Utc::now()).await {
        Ok(report) => report,
        Err(err) => {
            // Best-effort: record the failure (with its config context)
            // without masking the error we are about to return.
            let detail = serde_json::json!({
                "dry_run": config.dry_run,
                "force": config.force,
                "out_dir": config.out_dir.display().to_string(),
                "keep_days": config.keep_days,
                "page_size": config.page_size,
            })
            .to_string();
            if let Err(finish_err) = taskrun::finish(
                &db,
                run_id,
                task_runs::TaskRunStatus::Failed,
                &detail,
                Some(&err.to_string()),
            )
            .await
            {
                eprintln!("geofeed-export: failed to record failure: {finish_err}");
            }
            return Err(err.into());
        }
    };

    let detail = detail_json(&report, &config).to_string();
    taskrun::finish(
        &db,
        run_id,
        task_runs::TaskRunStatus::Completed,
        &detail,
        None,
    )
    .await?;

    print_summary(&report, cli.dry_run);
    Ok(())
}

/// The run-detail JSON: the config the run used plus its outcome.
fn detail_json(report: &ExportReport, config: &ExportConfig) -> serde_json::Value {
    serde_json::json!({
        "dry_run": config.dry_run,
        "force": config.force,
        "out_dir": config.out_dir.display().to_string(),
        "keep_days": config.keep_days,
        "page_size": config.page_size,
        "filename": report.filename,
        "rows": report.rows,
        "bytes": report.bytes,
        "skipped_empty": report.skipped_empty,
        "already_present": report.already_present,
        "pruned": report.pruned,
        "prune_errors": report.prune_errors,
        "sidecar_error": report.sidecar_error,
    })
}

/// Print the outcome lines: what was written (or counted) and what was
/// pruned. Failures that did not abort the committed run are logged at
/// `warn` rather than printed, so they carry a level and a timestamp.
fn print_summary(report: &ExportReport, dry_run: bool) {
    if report.already_present {
        if dry_run {
            println!(
                "geofeed-export: dry run — {} is already committed, so nothing would be written (use --force to replace)",
                report.filename
            );
        } else {
            println!(
                "geofeed-export: {} is already committed; pass --force to replace it",
                report.filename
            );
        }
    } else if report.skipped_empty {
        println!("geofeed-export: no contained entries; no file written");
    } else if dry_run {
        println!(
            "geofeed-export: dry run — would write {} row(s) to {}",
            report.rows, report.filename
        );
    } else {
        println!(
            "geofeed-export: wrote {} ({} row(s), {} byte(s))",
            report.filename, report.rows, report.bytes
        );
    }

    if !report.pruned.is_empty() {
        let verb = if dry_run { "would prune" } else { "pruned" };
        println!(
            "geofeed-export: {verb} {} old file(s): {}",
            report.pruned.len(),
            report.pruned.join(", ")
        );
    }

    if let Some(err) = &report.sidecar_error {
        tracing::warn!(
            error = %err,
            file = %report.filename,
            "manifest not written — the Geofeeds app will not link this day until a --force rerun"
        );
    }

    if !report.prune_errors.is_empty() {
        tracing::warn!(
            count = report.prune_errors.len(),
            prune_errors = %report.prune_errors.join("; "),
            "retention did not complete"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every env var this binary reads through clap's `env` feature: its own
    /// `GEOFEED_EXPORT_*` vars, the shared `DATABASE_URL`, and the `DB_*`
    /// pool knobs the flattened `DbArgs` reads. All are cleared so an
    /// out-of-range ambient value (or a leak from another test) can't make
    /// every parse in this module fail spuriously.
    const ENV_KEYS: [&str; 11] = [
        "GEOFEED_EXPORT_DIR",
        "GEOFEED_EXPORT_KEEP_DAYS",
        "GEOFEED_EXPORT_PAGE_SIZE",
        "GEOFEED_EXPORT_DRY_RUN",
        "GEOFEED_EXPORT_FORCE",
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
        // GIVEN no env, with the required out dir on the CLI
        clear_env();
        // WHEN parsing
        let cli =
            Cli::try_parse_from(["geofeed-export", "--out-dir", "/tmp/exports"]).expect("parse");
        // THEN the built-in defaults hold
        assert_eq!(cli.out_dir, "/tmp/exports");
        assert_eq!(cli.keep_days, geofeed_export::DEFAULT_KEEP_DAYS);
        assert_eq!(cli.page_size, geofeed_export::DEFAULT_PAGE_SIZE);
        assert!(!cli.dry_run);
        assert!(!cli.force);
    }

    #[test]
    #[serial_test::serial(env)]
    fn env_supplies_every_flag_when_no_flags_given() {
        // GIVEN the producer env vars set and no CLI flags
        set_env(&[
            ("GEOFEED_EXPORT_DIR", "/srv/exports"),
            ("GEOFEED_EXPORT_KEEP_DAYS", "14"),
            ("GEOFEED_EXPORT_PAGE_SIZE", "1000"),
            ("GEOFEED_EXPORT_DRY_RUN", "true"),
            ("GEOFEED_EXPORT_FORCE", "true"),
        ]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["geofeed-export"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.out_dir, "/srv/exports");
        assert_eq!(cli.keep_days, 14);
        assert_eq!(cli.page_size, 1000);
        assert!(cli.dry_run);
        assert!(cli.force);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN env values and conflicting CLI flags
        set_env(&[
            ("GEOFEED_EXPORT_DIR", "/env/dir"),
            ("GEOFEED_EXPORT_KEEP_DAYS", "14"),
            ("GEOFEED_EXPORT_PAGE_SIZE", "1000"),
        ]);
        // WHEN parsing with explicit flags
        let cli = Cli::try_parse_from([
            "geofeed-export",
            "--out-dir",
            "/cli/dir",
            "--keep-days",
            "3",
            "--page-size",
            "50",
        ])
        .expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.out_dir, "/cli/dir");
        assert_eq!(cli.keep_days, 3);
        assert_eq!(cli.page_size, 50);
    }

    #[test]
    #[serial_test::serial(env)]
    fn missing_out_dir_is_rejected() {
        // GIVEN no out dir anywhere
        clear_env();
        // WHEN parsing
        let err = Cli::try_parse_from(["geofeed-export"]).expect_err("missing dir must fail");
        // THEN clap reports the missing required argument
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_out_dir_env_is_rejected() {
        // GIVEN a blank GEOFEED_EXPORT_DIR (a forgotten value)
        set_env(&[("GEOFEED_EXPORT_DIR", "   ")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["geofeed-export"]).expect_err("blank dir must fail");
        // THEN it is an explicit validation error, not a silent fallback
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    #[serial_test::serial(env)]
    fn out_of_range_keep_days_is_rejected() {
        // GIVEN a zero and an over-max retention
        for raw in ["0", "3651"] {
            set_env(&[("GEOFEED_EXPORT_KEEP_DAYS", raw)]);
            // WHEN parsing
            let err = Cli::try_parse_from(["geofeed-export"])
                .expect_err("out-of-range keep-days must fail");
            // THEN the bounded parser rejects it
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{raw} accepted"
            );
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn out_of_range_page_size_is_rejected() {
        // GIVEN a zero and an over-max page size
        for raw in ["0", "100001"] {
            set_env(&[("GEOFEED_EXPORT_PAGE_SIZE", raw)]);
            // WHEN parsing
            let err = Cli::try_parse_from(["geofeed-export"])
                .expect_err("out-of-range page-size must fail");
            // THEN the bounded parser rejects it
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{raw} accepted"
            );
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn missing_database_url_leaves_no_db_config() {
        // GIVEN no connection string anywhere
        clear_env();
        let cli =
            Cli::try_parse_from(["geofeed-export", "--out-dir", "/tmp/exports"]).expect("parse");
        // THEN there is no db config — the required-database check in `run`
        // treats this as fatal (the export *is* this binary's output)
        assert!(cli.db_args.to_db_config().is_none());
    }
}
