//! `geofeed-purge` — one-shot: delete stored RDAP results (and their
//! cascaded geofeed entries) that the NRO delegation table no longer
//! vouches for, then exit.
//!
//! A `rdap_results` row is **stale** when no `nro_ip_networks` row both
//! *contains* its address and carries the *same registry* — the delegation
//! was removed, or moved to another RIR. `geofeed_entries` are never
//! selected directly: they hang off their result via `ON DELETE CASCADE`,
//! so a deleted result takes its advertised feed's lines with it.
//! `geofeed_errors` and `rdap_errors` rows are swept in the same pass on
//! the same rule applied to the error's own queried address — they have no
//! FK to cascade from, because a geofeed fetch failure or an RDAP-query
//! failure records its error without ever storing a result row.
//!
//! The same sweep runs inside `nro-dequeue` at every drain edge (see
//! [`task_bin::stale`]); this binary is the standalone, cron-schedulable
//! form of that job — run it whenever the delegation tables have been
//! reloaded and you want the result store reconciled without waiting for a
//! worker's next drain.
//!
//! The guards in [`task_bin::stale`] stand the sweep down — reporting the
//! reason, never silently deleting nothing — when the delegation tables are
//! empty, when a swept registry has no delegations at all (a partial
//! snapshot), or when the stale share of a registry's stored results
//! exceeds `--max-delete-ratio` (a truncated feed, not a day of churn).
//!
//! A database is required: the delete *is* the run's output, so a missing
//! `DATABASE_URL` fails rather than silently doing nothing. Connection
//! settings come from the shared [`DbArgs`] (clap flag → real env → `.env`
//! file → built-in default), exactly like the other task binaries.
//!
//! Flags read from the environment too (clap `env`, after `.env` loads):
//! CLI → real env → `.env` → default, and a blank value is a startup error,
//! not a silent fallback. Producer vars are `GEOFEED_PURGE_*`.

use std::process::ExitCode;

use clap::Parser;
use db::{
    Db,
    results::{Registry, all_registries},
    task_runs,
};
use task_bin::cli::{DbArgs, parse_bounded, parse_ratio};
use task_bin::stale::{self, SweepOutcome, SweepReport};
use task_bin::taskrun;

/// The `task_runs` task name this binary records under.
const TASK_NAME: &str = "geofeed-purge";
/// Upper bound on the per-batch delete size.
const MAX_BATCH_SIZE: u64 = 100_000;

/// Delete RDAP results (and cascaded geofeed entries) no longer covered by
/// a same-registry NRO delegation.
#[derive(Debug, Parser)]
#[command(
    name = "geofeed-purge",
    version,
    about = "Delete RDAP results (and cascaded geofeed entries) no longer covered by an NRO delegation"
)]
struct Cli {
    /// Registry to sweep (repeatable, and comma-separated within one flag).
    /// Defaults to all five RIRs when omitted.
    /// Env: `GEOFEED_PURGE_REGISTRY` (a blank value is rejected).
    #[arg(
        long,
        env = "GEOFEED_PURGE_REGISTRY",
        value_delimiter = ',',
        value_parser = parse_registry
    )]
    registry: Vec<Registry>,

    /// Result rows deleted per batch; the sweep loops until a pass deletes
    /// none, so a large backlog never pins a long transaction.
    /// Env: `GEOFEED_PURGE_BATCH_SIZE` (1..=100000).
    #[arg(
        long,
        env = "GEOFEED_PURGE_BATCH_SIZE",
        default_value_t = stale::DEFAULT_BATCH_SIZE,
        value_parser = parse_batch_size
    )]
    batch_size: u64,

    /// Max share of a registry's stored results the sweep may delete in one
    /// pass (0.0..=1.0); a bigger share reads as a truncated delegation
    /// load and the sweep stands down instead.
    /// Env: `GEOFEED_PURGE_MAX_DELETE_RATIO`.
    #[arg(
        long,
        env = "GEOFEED_PURGE_MAX_DELETE_RATIO",
        default_value_t = stale::DEFAULT_MAX_DELETE_RATIO,
        value_parser = parse_max_delete_ratio
    )]
    max_delete_ratio: f64,

    /// Report what would be deleted without deleting anything.
    /// Env: `GEOFEED_PURGE_DRY_RUN` (`true`/`false`).
    #[arg(long, env = "GEOFEED_PURGE_DRY_RUN")]
    dry_run: bool,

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

/// clap value parser for `--batch-size` / `GEOFEED_PURGE_BATCH_SIZE`.
fn parse_batch_size(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(MAX_BATCH_SIZE))
}

/// clap value parser for `--max-delete-ratio` /
/// `GEOFEED_PURGE_MAX_DELETE_RATIO`.
fn parse_max_delete_ratio(raw: &str) -> Result<f64, String> {
    parse_ratio(raw)
}

#[tokio::main]
async fn main() -> ExitCode {
    // Load `.env` before clap reads the environment so the
    // `GEOFEED_PURGE_*` vars reach the `env` feature. Best-effort: a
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
            eprintln!("geofeed-purge: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Resolve the database, open the run row, sweep (or count, in dry-run),
/// and report the outcome in `task_runs`.
async fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let db_config = cli
        .db_args
        .to_db_config()
        .ok_or("DATABASE_URL is required (set --database-url or the DATABASE_URL env var)")?;
    let db = Db::connect(&db_config).await?;

    // Open the run row (and prune this task's old terminal runs) before the
    // sweep, so a failed purge is still visible on the dashboard.
    let run_id = taskrun::start(&db, TASK_NAME, taskrun::DEFAULT_KEEP_DAYS).await?;

    let registries: Vec<Registry> = if cli.registry.is_empty() {
        all_registries()
    } else {
        cli.registry.clone()
    };
    let config = stale::SweepConfig {
        batch_size: cli.batch_size,
        max_delete_ratio: cli.max_delete_ratio,
        dry_run: cli.dry_run,
    };

    let report = match stale::sweep_registries(&db, &registries, &config).await {
        Ok(report) => report,
        Err(err) => {
            // Best-effort: record the failure (with its config context)
            // without masking the error we are about to return.
            let detail = serde_json::json!({
                "dry_run": config.dry_run,
                "batch_size": config.batch_size,
                "max_delete_ratio": config.max_delete_ratio,
                "registries": registries.iter().map(ToString::to_string).collect::<Vec<_>>(),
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
                eprintln!("geofeed-purge: failed to record failure: {finish_err}");
            }
            return Err(err.into());
        }
    };

    let detail = report.to_detail_json(&config).to_string();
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

/// Print the per-registry outcome lines and the run total.
fn print_summary(report: &SweepReport, dry_run: bool) {
    let verb = if dry_run { "would delete" } else { "deleted" };
    for sweep in &report.sweeps {
        match sweep.outcome {
            SweepOutcome::Executed {
                results_deleted,
                entries_cascaded,
                geofeed_errors_deleted,
                rdap_errors_deleted,
            } => println!(
                "geofeed-purge: {}: {verb} {results_deleted} result(s), {}, {}, {}",
                sweep.registry,
                plural(entries_cascaded, "entry", "entries"),
                plural(geofeed_errors_deleted, "geofeed error", "geofeed errors"),
                plural(rdap_errors_deleted, "rdap error", "rdap errors"),
            ),
            SweepOutcome::Skipped(reason) => println!(
                "geofeed-purge: {}: skipped ({})",
                sweep.registry,
                reason.as_str()
            ),
        }
    }
    println!(
        "geofeed-purge: total {verb} {} result(s), {}, {}, {}",
        report.results_deleted(),
        plural(report.entries_cascaded(), "entry", "entries"),
        plural(
            report.geofeed_errors_deleted(),
            "geofeed error",
            "geofeed errors"
        ),
        plural(report.rdap_errors_deleted(), "rdap error", "rdap errors"),
    );
}

/// `n` with the right plural form: `1 entry`, `3 entries`.
fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every env var this binary reads through clap's `env` feature: its own
    /// `GEOFEED_PURGE_*` vars, the shared `DATABASE_URL`, and the `DB_*`
    /// pool knobs the flattened `DbArgs` reads. All are cleared so an
    /// out-of-range ambient value (or a leak from another test) can't make
    /// every parse in this module fail spuriously.
    const ENV_KEYS: [&str; 10] = [
        "GEOFEED_PURGE_REGISTRY",
        "GEOFEED_PURGE_BATCH_SIZE",
        "GEOFEED_PURGE_MAX_DELETE_RATIO",
        "GEOFEED_PURGE_DRY_RUN",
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
        let cli = Cli::try_parse_from(["geofeed-purge"]).expect("parse");
        // THEN the built-in defaults hold: every registry, real run
        assert!(cli.registry.is_empty(), "empty means all registries");
        assert_eq!(cli.batch_size, stale::DEFAULT_BATCH_SIZE);
        assert_eq!(cli.max_delete_ratio, stale::DEFAULT_MAX_DELETE_RATIO);
        assert!(!cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn env_supplies_every_flag_when_no_flags_given() {
        // GIVEN the producer env vars set and no CLI flags
        set_env(&[
            ("GEOFEED_PURGE_REGISTRY", "arin,apnic"),
            ("GEOFEED_PURGE_BATCH_SIZE", "250"),
            ("GEOFEED_PURGE_MAX_DELETE_RATIO", "0.25"),
            ("GEOFEED_PURGE_DRY_RUN", "true"),
        ]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["geofeed-purge"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.registry, vec![Registry::Arin, Registry::Apnic]);
        assert_eq!(cli.batch_size, 250);
        assert_eq!(cli.max_delete_ratio, 0.25);
        assert!(cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN env values and conflicting CLI flags
        set_env(&[
            ("GEOFEED_PURGE_REGISTRY", "arin"),
            ("GEOFEED_PURGE_BATCH_SIZE", "250"),
            ("GEOFEED_PURGE_MAX_DELETE_RATIO", "0.25"),
        ]);
        // WHEN parsing with explicit flags
        let cli = Cli::try_parse_from([
            "geofeed-purge",
            "--registry",
            "lacnic",
            "--batch-size",
            "99",
            "--max-delete-ratio",
            "0.75",
        ])
        .expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.registry, vec![Registry::Lacnic]);
        assert_eq!(cli.batch_size, 99);
        assert_eq!(cli.max_delete_ratio, 0.75);
    }

    #[test]
    #[serial_test::serial(env)]
    fn registry_accepts_repeated_and_comma_separated_flags() {
        // GIVEN the registry supplied both ways at once
        clear_env();
        // WHEN parsing
        let cli = Cli::try_parse_from([
            "geofeed-purge",
            "--registry",
            "arin,ripencc",
            "--registry",
            "afrinic",
        ])
        .expect("parse");
        // THEN both forms accumulate
        assert_eq!(
            cli.registry,
            vec![Registry::Arin, Registry::Ripencc, Registry::Afrinic]
        );
    }

    #[test]
    #[serial_test::serial(env)]
    fn unknown_registry_is_rejected() {
        // GIVEN a registry name that is not an RIR
        clear_env();
        // WHEN parsing
        let err = Cli::try_parse_from(["geofeed-purge", "--registry", "jpirr"])
            .expect_err("unknown registry must fail");
        // THEN it is a validation error naming the accepted set
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(
            err.to_string()
                .contains("arin|ripencc|apnic|lacnic|afrinic")
        );
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_registry_env_is_rejected() {
        // GIVEN a blank GEOFEED_PURGE_REGISTRY (a forgotten value)
        set_env(&[("GEOFEED_PURGE_REGISTRY", " ")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["geofeed-purge"]).expect_err("blank registry must fail");
        // THEN it is an explicit validation error, not a silent "all
        // registries" fallback
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    #[serial_test::serial(env)]
    fn zero_batch_size_env_is_rejected() {
        // GIVEN a zero batch size
        set_env(&[("GEOFEED_PURGE_BATCH_SIZE", "0")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["geofeed-purge"]).expect_err("zero batch size must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("below minimum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn oversized_batch_size_env_is_rejected() {
        // GIVEN a batch size above the maximum
        set_env(&[("GEOFEED_PURGE_BATCH_SIZE", "100001")]);
        // WHEN parsing
        let err =
            Cli::try_parse_from(["geofeed-purge"]).expect_err("over max batch size must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("above maximum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn ratio_accepts_the_whole_valid_range() {
        // GIVEN the endpoints and an interior value
        for (raw, want) in [("0", 0.0), ("0.05", 0.05), ("1", 1.0)] {
            set_env(&[("GEOFEED_PURGE_MAX_DELETE_RATIO", raw)]);
            // WHEN parsing
            let cli = Cli::try_parse_from(["geofeed-purge"]).expect("parse");
            // THEN the fraction round-trips
            assert_eq!(cli.max_delete_ratio, want, "{raw} should parse");
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn non_finite_and_out_of_range_ratios_are_rejected() {
        // GIVEN values that parse as `f64` but must not disable the guard
        for raw in ["nan", "NaN", "-0.1", "1.5", "inf", "  "] {
            set_env(&[("GEOFEED_PURGE_MAX_DELETE_RATIO", raw)]);
            // WHEN parsing
            let err =
                Cli::try_parse_from(["geofeed-purge"]).expect_err("invalid ratio must be rejected");
            // THEN it is a validation error, never a silent pass
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{raw:?} should be rejected"
            );
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn bool_env_parses_true_and_false() {
        // GIVEN the textual boolean env value `false`
        set_env(&[("GEOFEED_PURGE_DRY_RUN", "false")]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["geofeed-purge"]).expect("parse");
        // THEN it maps to off
        assert!(!cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn dry_run_flag_turns_it_on_without_env() {
        // GIVEN no dry-run env
        clear_env();
        // WHEN the flag is passed
        let cli = Cli::try_parse_from(["geofeed-purge", "--dry-run"]).expect("parse");
        // THEN dry-run is on
        assert!(cli.dry_run);
    }

    #[test]
    #[serial_test::serial(env)]
    fn missing_database_url_leaves_no_db_config() {
        // GIVEN no connection string anywhere
        clear_env();
        let cli = Cli::try_parse_from(["geofeed-purge"]).expect("parse");
        // THEN there is no db config — the required-database check in `run`
        // treats this as fatal (the delete *is* this binary's output)
        assert!(cli.db_args.to_db_config().is_none());
    }

    #[test]
    #[serial_test::serial(env)]
    fn database_url_is_resolved_from_the_shared_db_args() {
        // GIVEN a connection string via the shared DbArgs env
        set_env(&[("DATABASE_URL", "postgres://h/db")]);
        let cli = Cli::try_parse_from(["geofeed-purge"]).expect("parse");
        // WHEN the run resolves its database
        let config = cli.db_args.to_db_config().expect("db config");
        // THEN it comes from the shared flags, unchanged
        assert_eq!(config.url, "postgres://h/db");
    }
}
