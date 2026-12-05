//! `nro-extended-stats` — download the NRO extended delegated-stats file into
//! the work directory and load it into the NRO delegation tables.
//!
//! - **Atomic publish.** The body streams to a per-process `.part` file, is
//!   validated and loaded into the tables, then renamed into place. The rename
//!   is the commit point, so `nro-enqueue` never globs a snapshot whose
//!   reference tables were not written. UPSERTs are idempotent: a re-run
//!   converges.
//! - **Producer-owned tables, enqueue-owned queue.** The delegation tables
//!   advance with every snapshot even when every `nro-dequeue` worker is still
//!   draining and the enqueue refuses.
//! - **Loading also deletes.** The file is a complete snapshot, so rows the
//!   snapshot left out are retired — the only destructive step here. The
//!   outcome (performed, or withheld and why) is in the run detail under
//!   `sweep`; the guards live in [`task_bin::nro_store`].
//! - **A database is required.** The table write *is* the run's output, so a
//!   missing `DATABASE_URL` fails before spending the ~57 MB download rather
//!   than degrading to a silent no-op.
//!
//! The run detail carries the load's shape: flat counters, a `by_registry`
//! breakdown (all five RIRs, zero-filled), and `unknown_unparsed` for lines
//! naming no known RIR. Logic lives in `task_bin::nro` (URL, stamp, guard),
//! `task_bin::nro_store` (loader) and `task_bin::cli` (download plumbing).
//!
//! Flags read from the environment too (clap `env`, after `.env` loads):
//! CLI → real env → `.env` → default, and a blank value is a startup error,
//! not a silent fallback. Producer vars are `NRO_EXTENDED_STATS_*`;
//! `NRO_WORK_DIR`, `NRO_BASE_NAME` and `NRO_KEEP_DAYS` are shared with
//! `nro-enqueue`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use db::{results::all_registries, task_runs};
use task_bin::cli::{
    DbArgs, download_to_file, http_client, parse_bounded, parse_nonempty, read_first_line,
    run_or_exit,
};
use task_bin::nro::{self, NRO_BASE_NAME, NRO_EXTENDED_STATS_URL, NroError, STAMP_FORMAT};
use task_bin::nro_store::{self, MAX_STALE_DELETION_RATIO, StoreStats, SweepOutcome};
use task_bin::taskrun::{self, RequiredRecorder};

/// How long to wait for the ~57 MB download before giving up.
const DEFAULT_TIMEOUT_SECS: u64 = 300;
/// Default number of delegation records buffered per table-write batch.
const DEFAULT_BATCH_SIZE: usize = 1000;
/// The `task_runs` task name this binary records under.
const TASK_NAME: &str = "nro-extended-stats";

/// Download the NRO extended stats file, stamp the file name with the download
/// time, and load its records into the NRO delegation tables.
#[derive(Debug, Parser)]
#[command(name = "nro-extended-stats", version, about)]
struct Cli {
    /// Directory to write the timestamped file into.
    /// Shared with `nro-enqueue` via `NRO_WORK_DIR`.
    #[arg(long, env = "NRO_WORK_DIR", default_value = "work")]
    out_dir: PathBuf,

    /// Base file name before the download timestamp is appended.
    /// Shared with `nro-enqueue` via `NRO_BASE_NAME`.
    #[arg(long, env = "NRO_BASE_NAME", default_value = NRO_BASE_NAME)]
    base_name: String,

    /// Source URL of the NRO extended stats file.
    /// Env: `NRO_EXTENDED_STATS_URL` (a blank value is rejected).
    #[arg(
        long,
        env = "NRO_EXTENDED_STATS_URL",
        default_value = NRO_EXTENDED_STATS_URL,
        value_parser = parse_nonempty
    )]
    url: String,

    /// Request timeout in seconds (the file is ~57 MB).
    /// Env: `NRO_EXTENDED_STATS_TIMEOUT_SECS` (>= 1).
    #[arg(
        long,
        env = "NRO_EXTENDED_STATS_TIMEOUT_SECS",
        default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = parse_timeout_secs
    )]
    timeout: u64,

    /// Number of delegation records buffered per delegation-table write batch
    /// (one transaction per batch). Smaller batches hold the write locks for
    /// less time; larger batches mean fewer round trips.
    /// Env: `NRO_EXTENDED_STATS_BATCH_SIZE` (1..=1000000).
    #[arg(
        long,
        env = "NRO_EXTENDED_STATS_BATCH_SIZE",
        default_value_t = DEFAULT_BATCH_SIZE,
        value_parser = parse_batch_size
    )]
    batch_size: usize,

    /// Largest share of a delegation table the staleness sweep may delete in
    /// one pass (`0.0..=1.0`). A bigger deletion reads as a truncated feed
    /// rather than a day of churn, so the sweep stands down and reports
    /// `deletion_volume`. Raise it for a known bulk deallocation; `0.0` stops
    /// retiring entirely (any stale row trips the guard) and `1.0` removes the
    /// volume guard, leaving the serial, completeness and direction guards.
    /// Env: `NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO`.
    #[arg(
        long,
        env = "NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO",
        default_value_t = MAX_STALE_DELETION_RATIO,
        value_parser = parse_max_stale_deletion_ratio
    )]
    max_stale_deletion_ratio: f64,

    /// Days of this task's own completed/failed run history to keep; older
    /// terminal runs are pruned at startup.
    /// Shared across the task binaries via `NRO_KEEP_DAYS`.
    #[arg(
        long,
        env = "NRO_KEEP_DAYS",
        default_value_t = taskrun::DEFAULT_KEEP_DAYS,
        value_parser = parse_keep_days
    )]
    keep_days: u64,

    /// Database connection settings (shared across the task binaries).
    /// This binary requires a database, so `--database-url` / `DATABASE_URL`
    /// must be set.
    #[command(flatten)]
    db_args: DbArgs,
}

/// clap value parser for `--timeout` / `NRO_EXTENDED_STATS_TIMEOUT_SECS`
/// (open-ended upper bound, >= 1).
fn parse_timeout_secs(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, None)
}

/// clap value parser for `--batch-size` / `NRO_EXTENDED_STATS_BATCH_SIZE`.
fn parse_batch_size(raw: &str) -> Result<usize, String> {
    parse_bounded(raw, 1usize, Some(1_000_000))
}

/// clap value parser for `--max-stale-deletion-ratio` /
/// `NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO` (0.0..=1.0).
///
/// Hand-written rather than routed through [`parse_bounded`] because a ratio
/// has values that parse as `f64` yet must be rejected: `NaN` compares false
/// against everything, which would silently *disable* the guard.
fn parse_max_stale_deletion_ratio(raw: &str) -> Result<f64, String> {
    if raw.trim().is_empty() {
        return Err("empty value (unset the variable or provide a fraction)".into());
    }
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("not a valid fraction: {raw:?}"))?;
    if !v.is_finite() {
        return Err(format!("not a finite fraction: {raw:?}"));
    }
    if v < 0.0 {
        return Err(format!("below minimum 0: {v}"));
    }
    if v > 1.0 {
        return Err(format!("above maximum 1: {v}"));
    }
    Ok(v)
}

/// clap value parser for `--keep-days` / `NRO_KEEP_DAYS` (open-ended upper).
fn parse_keep_days(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, None)
}

fn main() -> ExitCode {
    // Load `.env` before clap reads the environment so the shared `NRO_*`
    // vars reach the `env` feature. Best-effort: a missing `.env` is normal
    // in production, where real env vars are injected instead.
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    run_or_exit("nro-extended-stats", || run(&cli))
}

/// Run the download → guard → table-load → publish pipeline, recording the
/// outcome in `task_runs`.
///
/// The database is resolved (and connected) before anything else: the
/// delegation-table load is this run's primary output, so a missing connection
/// must fail immediately rather than after a ~57 MB download.
fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let db_config = require_db_config(cli)?;
    let rec = RequiredRecorder::begin(TASK_NAME, cli.keep_days, db_config)?;

    match publish(cli, &rec) {
        Ok(out) => {
            let detail = serde_json::json!({
                "bytes": out.bytes,
                "path": out.path.display().to_string(),
                "url": cli.url,
                "downloaded": out.stamp,
                "snapshot_serial": out.snapshot_serial,
                "networks_upserted": out.stored.networks_upserted,
                "asns_upserted": out.stored.asns_upserted,
                "skipped_serial": out.stored.skipped_serial,
                "skipped_summary": out.stored.skipped_summary,
                "skipped_iana": out.stored.skipped_iana,
                "unparsed": out.stored.unparsed,
                "by_registry": registry_detail_json(&out.stored),
                "unknown_unparsed": out.stored.unknown_unparsed,
                "batch_size": cli.batch_size,
                "max_stale_deletion_ratio": cli.max_stale_deletion_ratio,
                "sweep": sweep_detail(out.stored.sweep),
            })
            .to_string();
            rec.finish(task_runs::TaskRunStatus::Completed, &detail, None);
            println!(
                "wrote {} bytes to {} (source {}, downloaded {}; stored {} networks + {} asn-ranges; {}; {})",
                out.bytes,
                out.path.display(),
                cli.url,
                out.stamp,
                out.stored.networks_upserted,
                out.stored.asns_upserted,
                sweep_summary(out.stored.sweep),
                registry_summary(&out.stored),
            );
            Ok(())
        }
        Err(err) => {
            rec.finish(
                task_runs::TaskRunStatus::Failed,
                "{}",
                Some(&err.to_string()),
            );
            Err(err)
        }
    }
}

/// Resolve the database this binary requires, or the startup error [`run`]
/// reports — factored out so the tested message is the printed message.
fn require_db_config(cli: &Cli) -> Result<db::DbConfig, &'static str> {
    cli.db_args
        .to_db_config()
        .ok_or("DATABASE_URL is required (set --database-url or the DATABASE_URL env var)")
}

/// The staleness sweep's outcome as a stable JSON fragment for the run detail.
///
/// A withheld sweep reports its reason: "nothing was stale" and "we refused
/// to delete" must not look alike as a bare zero.
fn sweep_detail(sweep: SweepOutcome) -> serde_json::Value {
    match sweep {
        SweepOutcome::Executed { networks, asns } => serde_json::json!({
            "performed": true,
            "networks_deleted": networks,
            "asns_deleted": asns,
        }),
        SweepOutcome::Skipped(reason) => serde_json::json!({
            "performed": false,
            "reason": reason.as_str(),
        }),
        SweepOutcome::NotRun => serde_json::json!({
            "performed": false,
            "reason": "not_run",
        }),
    }
}

/// One-line human rendering of [`sweep_detail`]'s content for stdout.
fn sweep_summary(sweep: SweepOutcome) -> String {
    match sweep {
        SweepOutcome::Executed { networks, asns } => {
            format!("retired {networks} stale networks + {asns} stale asn-ranges")
        }
        SweepOutcome::Skipped(reason) => format!("sweep skipped: {}", reason.as_str()),
        SweepOutcome::NotRun => "sweep not run".to_string(),
    }
}

/// The per-registry counts as a stable JSON fragment for the run detail,
/// keyed by the lowercase RIR handle and always emitting all five,
/// zero-filled — a quiet registry reads as `0`, not an absent key.
fn registry_detail_json(stats: &StoreStats) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for registry in all_registries() {
        let counts = stats
            .by_registry
            .get(&registry)
            .copied()
            .unwrap_or_default();
        map.insert(
            registry.to_string(),
            serde_json::json!({
                "ip_records": counts.ip_records,
                "ipv4_rows": counts.ipv4_rows,
                "ipv6_rows": counts.ipv6_rows,
                "asn_records": counts.asn_records,
                "unparsed": counts.unparsed,
            }),
        );
    }
    serde_json::Value::Object(map)
}

/// One-line rendering of the per-registry counts for stdout, in the stable
/// registry order; unparsed terms appear only where they are nonzero.
fn registry_summary(stats: &StoreStats) -> String {
    let parts: Vec<String> = all_registries()
        .iter()
        .map(|registry| {
            let counts = stats.by_registry.get(registry).copied().unwrap_or_default();
            let unparsed = if counts.unparsed == 0 {
                String::new()
            } else {
                format!(" +{} unparsed", counts.unparsed)
            };
            format!(
                "{registry} {}v4+{}v6/{}asn{unparsed}",
                counts.ipv4_rows, counts.ipv6_rows, counts.asn_records
            )
        })
        .collect();
    let unknown = if stats.unknown_unparsed == 0 {
        String::new()
    } else {
        format!(", unknown +{} unparsed", stats.unknown_unparsed)
    };
    format!("by registry: {}{unknown}", parts.join(", "))
}

/// What one successful run produced, for the run detail and the console report.
struct Outcome {
    /// Bytes downloaded.
    bytes: u64,
    /// The published snapshot path.
    path: PathBuf,
    /// The download stamp (compact UTC).
    stamp: String,
    /// The snapshot's NRO serial, if its first record carried one.
    snapshot_serial: Option<String>,
    /// The delegation-table write counts.
    stored: StoreStats,
}

/// The download → guard → table-load → atomic-publish pipeline proper.
///
/// Tables load from the staged file before the rename, so the rename is the
/// commit point.
fn publish(cli: &Cli, rec: &RequiredRecorder) -> Result<Outcome, Box<dyn std::error::Error>> {
    let client = http_client(Duration::from_secs(cli.timeout))?;

    // Per-process `.part` staging: a failed download never leaves a corrupt
    // file under the published name, and `latest_stats_file` ignores `.part`.
    let staging = cli
        .out_dir
        .join(format!("{}.{}.part", cli.base_name, std::process::id()));

    // Everything before the commit point: download, format guard, table load.
    // Any failure discards the staging file, so a persistent failure cannot
    // pile up ~57 MB per run.
    let staged = (|| -> Result<(u64, Option<String>, StoreStats), Box<dyn std::error::Error>> {
        let bytes = download_to_file(&client, &cli.url, &staging)?;
        if bytes == 0 {
            return Err(NroError::EmptyPayload.into());
        }
        // Guard against a truncated or wrong download before publishing.
        let first_line = read_first_line(&staging)?;
        nro::validate_first_line(&first_line)?;
        let snapshot_serial = nro::serial_of(&first_line).map(str::to_string);
        // The load `block_on`s the recorder's runtime, which is deliberately
        // *not* entered during the blocking download above (a nested runtime
        // would panic).
        let stored = load_tables(
            &staging,
            snapshot_serial.as_deref(),
            cli.batch_size,
            cli.max_stale_deletion_ratio,
            rec,
        )?;
        Ok((bytes, snapshot_serial, stored))
    })();

    let (bytes, snapshot_serial, stored) = match staged {
        Ok(ok) => ok,
        Err(err) => {
            let _ = std::fs::remove_file(&staging);
            return Err(err);
        }
    };

    // Stamp with the completion time and publish atomically.
    let when = chrono::Utc::now();
    let out_path = nro::default_output_path(&cli.out_dir, &cli.base_name, when);
    if let Err(err) = std::fs::rename(&staging, &out_path) {
        let _ = std::fs::remove_file(&staging);
        return Err(err.into());
    }

    Ok(Outcome {
        bytes,
        path: out_path,
        stamp: when.format(STAMP_FORMAT).to_string(),
        snapshot_serial,
        stored,
    })
}

/// Stream `path` into the NRO delegation tables on the recorder's runtime.
///
/// A failure propagates: nothing is published, so the queue never advances
/// past the reference data.
fn load_tables(
    path: &Path,
    snapshot_serial: Option<&str>,
    batch_size: usize,
    max_stale_deletion_ratio: f64,
    rec: &RequiredRecorder,
) -> Result<StoreStats, Box<dyn std::error::Error>> {
    // A larger buffer keeps the read-syscall count low over the ~57 MB stream.
    let file = std::fs::File::open(path)?;
    let reader = std::io::BufReader::with_capacity(256 * 1024, file);
    Ok(rec.block_on(nro_store::store_stats(
        rec.db(),
        reader,
        snapshot_serial,
        batch_size,
        max_stale_deletion_ratio,
    ))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use db::results::Registry;
    use task_bin::nro_store::RegistryStats;

    /// Every env var this binary reads through clap's `env` feature, including
    /// the shared `DATABASE_URL` the required-database check consumes.
    const ENV_KEYS: [&str; 8] = [
        "NRO_WORK_DIR",
        "NRO_BASE_NAME",
        "NRO_EXTENDED_STATS_URL",
        "NRO_EXTENDED_STATS_TIMEOUT_SECS",
        "NRO_EXTENDED_STATS_BATCH_SIZE",
        "NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO",
        "NRO_KEEP_DAYS",
        "DATABASE_URL",
    ];

    /// Clear every env var this binary reads. Each env-touching test calls this
    /// first (via `set_env` or directly) so a panicking test's leftovers can't
    /// leak forward.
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
    fn env_supplies_url_and_timeout_when_no_flags_given() {
        // GIVEN the producer env vars set and no CLI flags
        set_env(&[
            ("NRO_EXTENDED_STATS_URL", "https://mirror.example/stats"),
            ("NRO_EXTENDED_STATS_TIMEOUT_SECS", "120"),
            ("NRO_EXTENDED_STATS_BATCH_SIZE", "250"),
            ("NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO", "0.25"),
            ("NRO_WORK_DIR", "/tmp/nro-out"),
            ("NRO_BASE_NAME", "custom-stats"),
            ("NRO_KEEP_DAYS", "7"),
        ]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["nro-extended-stats"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.url, "https://mirror.example/stats");
        assert_eq!(cli.timeout, 120);
        assert_eq!(cli.batch_size, 250);
        assert_eq!(cli.max_stale_deletion_ratio, 0.25);
        assert_eq!(cli.out_dir, PathBuf::from("/tmp/nro-out"));
        assert_eq!(cli.base_name, "custom-stats");
        assert_eq!(cli.keep_days, 7);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN an env timeout and a conflicting CLI flag
        set_env(&[
            ("NRO_EXTENDED_STATS_TIMEOUT_SECS", "120"),
            ("NRO_EXTENDED_STATS_BATCH_SIZE", "250"),
            ("NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO", "0.25"),
        ]);
        // WHEN parsing with explicit flags
        let cli = Cli::try_parse_from([
            "nro-extended-stats",
            "--timeout",
            "45",
            "--batch-size",
            "999",
            "--max-stale-deletion-ratio",
            "0.5",
        ])
        .expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.timeout, 45);
        assert_eq!(cli.batch_size, 999);
        assert_eq!(cli.max_stale_deletion_ratio, 0.5);
    }

    #[test]
    #[serial_test::serial(env)]
    fn built_in_defaults_apply_when_env_unset() {
        // GIVEN no env and no flags
        clear_env();
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-extended-stats"]).expect("parse");
        // THEN the built-in defaults hold
        assert_eq!(cli.url, NRO_EXTENDED_STATS_URL);
        assert_eq!(cli.timeout, DEFAULT_TIMEOUT_SECS);
        assert_eq!(cli.batch_size, DEFAULT_BATCH_SIZE);
        assert_eq!(cli.max_stale_deletion_ratio, MAX_STALE_DELETION_RATIO);
        assert_eq!(cli.out_dir, PathBuf::from("work"));
        assert_eq!(cli.base_name, NRO_BASE_NAME);
        assert_eq!(cli.keep_days, taskrun::DEFAULT_KEEP_DAYS);
    }

    #[test]
    #[serial_test::serial(env)]
    fn padded_env_values_are_trimmed() {
        // GIVEN padded url, timeout and batch-size env values (clap does not
        // trim env)
        set_env(&[
            ("NRO_EXTENDED_STATS_URL", "  https://example.test/stats  "),
            ("NRO_EXTENDED_STATS_TIMEOUT_SECS", " 90 "),
            ("NRO_EXTENDED_STATS_BATCH_SIZE", " 500 "),
            ("NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO", " 0.12 "),
        ]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-extended-stats"]).expect("parse");
        // THEN the parsers trim the padding
        assert_eq!(cli.url, "https://example.test/stats");
        assert_eq!(cli.timeout, 90);
        assert_eq!(cli.batch_size, 500);
        assert_eq!(cli.max_stale_deletion_ratio, 0.12);
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_url_env_is_rejected() {
        // GIVEN a blank NRO_EXTENDED_STATS_URL (a forgotten value)
        set_env(&[("NRO_EXTENDED_STATS_URL", "   ")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-extended-stats"]).expect_err("blank url must fail");
        // THEN it is an explicit validation error, not a silent default
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_timeout_env_is_rejected() {
        // GIVEN a blank NRO_EXTENDED_STATS_TIMEOUT_SECS
        set_env(&[("NRO_EXTENDED_STATS_TIMEOUT_SECS", "")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-extended-stats"]).expect_err("blank timeout must fail");
        // THEN it is rejected rather than silently defaulting
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn below_min_timeout_env_is_rejected() {
        // GIVEN a zero timeout
        set_env(&[("NRO_EXTENDED_STATS_TIMEOUT_SECS", "0")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-extended-stats"]).expect_err("zero timeout must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("below minimum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_batch_size_env_is_rejected() {
        // GIVEN a blank NRO_EXTENDED_STATS_BATCH_SIZE
        set_env(&[("NRO_EXTENDED_STATS_BATCH_SIZE", "")]);
        // WHEN parsing
        let err =
            Cli::try_parse_from(["nro-extended-stats"]).expect_err("blank batch size must fail");
        // THEN it is rejected rather than silently defaulting
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn out_of_range_batch_size_env_is_rejected() {
        // GIVEN an over-max NRO_EXTENDED_STATS_BATCH_SIZE
        set_env(&[("NRO_EXTENDED_STATS_BATCH_SIZE", "2000000")]);
        // WHEN parsing
        let err =
            Cli::try_parse_from(["nro-extended-stats"]).expect_err("over max batch size must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("above maximum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_stale_deletion_ratio_env_is_rejected() {
        // GIVEN a blank NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO
        set_env(&[("NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO", "")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["nro-extended-stats"])
            .expect_err("blank deletion ratio must fail");
        // THEN it is rejected rather than silently defaulting
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    fn stale_deletion_ratio_accepts_the_closed_unit_interval() {
        // GIVEN the endpoints and interior values, padded
        // THEN they parse to the intended fractions
        assert_eq!(parse_max_stale_deletion_ratio("0").expect("zero"), 0.0);
        assert_eq!(
            parse_max_stale_deletion_ratio("0.05").expect("default-ish"),
            0.05
        );
        assert_eq!(
            parse_max_stale_deletion_ratio(" 0.5 ").expect("padded"),
            0.5
        );
        assert_eq!(parse_max_stale_deletion_ratio("1").expect("one"), 1.0);
    }

    #[test]
    fn stale_deletion_ratio_rejects_values_outside_the_unit_interval() {
        // GIVEN a share above the whole table, and a negative one
        // THEN both are rejected with the bound that was violated
        assert!(
            parse_max_stale_deletion_ratio("1.01")
                .unwrap_err()
                .contains("above maximum")
        );
        assert!(
            parse_max_stale_deletion_ratio("-0.1")
                .unwrap_err()
                .contains("below minimum")
        );
    }

    #[test]
    fn stale_deletion_ratio_rejects_values_that_are_not_usable_fractions() {
        // GIVEN values that parse as `f64` but cannot drive a share
        // comparison: `NaN` in particular compares false against
        // everything, which is the wrong direction for a safety guard
        // THEN each is rejected before it can reach the sweep
        assert!(
            parse_max_stale_deletion_ratio("nan")
                .unwrap_err()
                .contains("not a finite fraction")
        );
        assert!(
            parse_max_stale_deletion_ratio("inf")
                .unwrap_err()
                .contains("not a finite fraction")
        );
        assert!(
            parse_max_stale_deletion_ratio("-infinity")
                .unwrap_err()
                .contains("not a finite fraction")
        );
        assert!(
            parse_max_stale_deletion_ratio("abc")
                .unwrap_err()
                .contains("not a valid fraction")
        );
        assert!(
            parse_max_stale_deletion_ratio("   ")
                .unwrap_err()
                .contains("empty value")
        );
    }

    #[test]
    #[serial_test::serial(env)]
    fn missing_database_url_is_reported_as_required() {
        // GIVEN no connection string anywhere (this binary used to run offline)
        clear_env();
        let cli = Cli::try_parse_from(["nro-extended-stats"]).expect("parse");
        // WHEN the run resolves its database — the same function `run` calls
        // before it spends the download
        // THEN a missing DATABASE_URL is the required-database error
        let err = require_db_config(&cli).expect_err("missing DATABASE_URL must fail");
        assert!(err.contains("DATABASE_URL is required"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn database_url_is_resolved_from_the_shared_db_args() {
        // GIVEN a connection string via the shared DbArgs env
        set_env(&[("DATABASE_URL", "postgres://h/db")]);
        let cli = Cli::try_parse_from(["nro-extended-stats"]).expect("parse");
        // WHEN the run resolves its database
        let config = require_db_config(&cli).expect("db config");
        // THEN it comes from the shared flags, unchanged
        assert_eq!(config.url, "postgres://h/db");
    }

    #[test]
    #[serial_test::serial(env)]
    fn an_explicit_database_url_flag_satisfies_the_requirement() {
        // GIVEN no env connection string but an explicit flag
        clear_env();
        let cli =
            Cli::try_parse_from(["nro-extended-stats", "--database-url", "postgres://flag/db"])
                .expect("parse");
        // WHEN the run resolves its database
        let config = require_db_config(&cli).expect("db config");
        // THEN the flag satisfies the required-database contract
        assert_eq!(config.url, "postgres://flag/db");
    }

    /// The five RIR handles this binary must always report.
    const HANDLES: [&str; 5] = ["arin", "ripencc", "apnic", "lacnic", "afrinic"];

    /// A `StoreStats` carrying one registry's counts, for the renderers.
    fn stats_with(registry: Registry, counts: RegistryStats) -> StoreStats {
        let mut stats = StoreStats::default();
        stats.by_registry.insert(registry, counts);
        stats
    }

    #[test]
    fn registry_detail_json_emits_all_five_handles_zero_filled() {
        // GIVEN a pass that wrote nothing at all
        let stats = StoreStats::default();
        // WHEN rendered for the run detail
        let json = registry_detail_json(&stats);
        // THEN all five RIRs are present — a quiet registry reads as zero,
        // never as a missing key
        let map = json.as_object().expect("a JSON object");
        let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["afrinic", "apnic", "arin", "lacnic", "ripencc"]);
        // AND each carries the full stable field set at zero
        for handle in HANDLES {
            assert_eq!(
                map[handle],
                serde_json::json!({
                    "ip_records": 0,
                    "ipv4_rows": 0,
                    "ipv6_rows": 0,
                    "asn_records": 0,
                    "unparsed": 0,
                }),
                "{handle} should be zero-filled"
            );
        }
    }

    #[test]
    fn registry_detail_json_reports_each_registry_separately() {
        // GIVEN a pass that wrote v4 + v6 for arin and left the others alone
        let mut stats = stats_with(
            Registry::Arin,
            RegistryStats {
                ip_records: 3,
                ipv4_rows: 5,
                ipv6_rows: 1,
                asn_records: 2,
                unparsed: 4,
            },
        );
        stats.by_registry.insert(
            Registry::Apnic,
            RegistryStats {
                ipv6_rows: 7,
                ..Default::default()
            },
        );
        // WHEN rendered
        let map = registry_detail_json(&stats)
            .as_object()
            .expect("a JSON object")
            .clone();
        // THEN each registry reports its own numbers and the untouched ones
        // stay zero
        assert_eq!(
            map["arin"],
            serde_json::json!({
                "ip_records": 3,
                "ipv4_rows": 5,
                "ipv6_rows": 1,
                "asn_records": 2,
                "unparsed": 4,
            })
        );
        assert_eq!(map["apnic"]["ipv6_rows"], serde_json::json!(7));
        assert_eq!(map["apnic"]["ipv4_rows"], serde_json::json!(0));
        assert_eq!(map["ripencc"]["asn_records"], serde_json::json!(0));
    }

    #[test]
    fn registry_summary_lists_every_registry_in_the_stable_order() {
        // GIVEN a pass that wrote nothing
        // WHEN rendered for stdout
        let line = registry_summary(&StoreStats::default());
        // THEN every registry appears, in the canonical order, with no
        // unparsed term
        assert_eq!(
            line,
            "by registry: arin 0v4+0v6/0asn, ripencc 0v4+0v6/0asn, apnic 0v4+0v6/0asn, \
             lacnic 0v4+0v6/0asn, afrinic 0v4+0v6/0asn"
        );
    }

    #[test]
    fn registry_summary_shows_unparsed_only_where_it_happened() {
        // GIVEN arin with rejections of its own, plus unattributable ones
        let mut stats = stats_with(
            Registry::Arin,
            RegistryStats {
                ipv4_rows: 2,
                asn_records: 1,
                unparsed: 3,
                ..Default::default()
            },
        );
        stats.unknown_unparsed = 2;
        // WHEN rendered
        let line = registry_summary(&stats);
        // THEN arin's term carries its unparsed count, the clean registries
        // do not, and the unknown bucket gets its own term
        assert_eq!(
            line,
            "by registry: arin 2v4+0v6/1asn +3 unparsed, ripencc 0v4+0v6/0asn, \
             apnic 0v4+0v6/0asn, lacnic 0v4+0v6/0asn, afrinic 0v4+0v6/0asn, unknown +2 unparsed"
        );
    }
}
