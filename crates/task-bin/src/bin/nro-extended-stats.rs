//! `nro-extended-stats` — download the NRO extended (combined) delegated-stats
//! file into the work directory.
//!
//! The Number Resource Organization merges the five RIR registries' delegated
//! resource records into one pipe-delimited *extended* stream (per-record
//! integrity hashes + `e-stats` markers). This binary fetches the live file and
//! writes it to disk under a name stamped with the download time, e.g.
//! `work/nro-delegated-stats-20261108T145855Z`, so each run leaves a
//! timestamped snapshot of the moment the download completed.
//!
//! The download is published **atomically**: the body is streamed to a
//! per-process `.part` staging file, validated, and only then renamed to the
//! final timestamped path. A mid-stream failure, an empty body, or a payload
//! that fails the format guard therefore never leaves a corrupt file under the
//! name consumers glob for.
//!
//! The pure logic (URL, filename stamp, payload guard) lives in the
//! `task_bin::nro` library; the streaming download and first-line read are
//! shared plumbing in `task_bin::cli`. This binary is a thin CLI over both.
//!
//! **Every flag is also readable from the environment** (clap's `env` feature,
//! after a local `.env` is loaded via `dotenvy`), so precedence is
//! CLI flag → real env → `.env` file → built-in default. The source URL and
//! request timeout are producer-specific (`NRO_EXTENDED_STATS_URL`,
//! `NRO_EXTENDED_STATS_TIMEOUT_SECS`); the output directory, base name and
//! run-retention are shared with `nro-enqueue` (`NRO_WORK_DIR`,
//! `NRO_BASE_NAME`, `NRO_KEEP_DAYS`). A blank value for any flag is an
//! explicit startup error rather than a silent fallback — unset the variable
//! to use the default.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use db::task_runs;
use task_bin::cli::{
    DbArgs, download_to_file, http_client, parse_bounded, parse_nonempty, read_first_line,
    run_or_exit,
};
use task_bin::nro::{self, NRO_BASE_NAME, NRO_EXTENDED_STATS_URL, NroError, STAMP_FORMAT};
use task_bin::taskrun;

/// How long to wait for the ~57 MB download before giving up.
const DEFAULT_TIMEOUT_SECS: u64 = 300;
/// The `task_runs` task name this binary records under.
const TASK_NAME: &str = "nro-extended-stats";

/// Download the NRO extended stats file into the work directory, stamping the
/// file name with the download time.
///
/// The output directory, base name and run-retention are shared with
/// `nro-enqueue` via the environment (`NRO_WORK_DIR`, `NRO_BASE_NAME`,
/// `NRO_KEEP_DAYS`), so one `.env` points the producer and the consumer at the
/// same snapshot directory.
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

    /// Days of this task's own completed/failed run history to keep; older
    /// terminal runs are pruned at startup. Recording is best-effort: with no
    /// `DATABASE_URL` configured the binary runs exactly as before.
    /// Shared across the task binaries via `NRO_KEEP_DAYS`.
    #[arg(
        long,
        env = "NRO_KEEP_DAYS",
        default_value_t = taskrun::DEFAULT_KEEP_DAYS,
        value_parser = parse_keep_days
    )]
    keep_days: u64,

    /// Database connection settings (shared across the task binaries).
    /// Optional here: with no `--database-url` / `DATABASE_URL` the binary runs
    /// offline and records nothing.
    #[command(flatten)]
    db_args: DbArgs,
}

/// clap value parser for `--timeout` / `NRO_EXTENDED_STATS_TIMEOUT_SECS`
/// (open-ended upper bound, >= 1).
fn parse_timeout_secs(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, None)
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

/// Run the download → guard → atomic-publish pipeline, recording the outcome
/// in `task_runs` best-effort (a no-op when no database is configured).
fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let rec = taskrun::SyncRecorder::begin(TASK_NAME, cli.keep_days, cli.db_args.to_db_config());
    match publish(cli) {
        Ok((bytes, out_path, stamp)) => {
            let detail = serde_json::json!({
                "bytes": bytes,
                "path": out_path.display().to_string(),
                "url": cli.url,
                "downloaded": stamp,
            })
            .to_string();
            rec.finish(task_runs::TaskRunStatus::Completed, &detail, None);
            println!(
                "wrote {bytes} bytes to {} (source {}, downloaded {stamp})",
                out_path.display(),
                cli.url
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

/// The download → guard → atomic-publish pipeline proper. Returns the byte
/// count, the published path and the download stamp so the caller can record
/// and report them.
fn publish(cli: &Cli) -> Result<(u64, PathBuf, String), Box<dyn std::error::Error>> {
    let client = http_client(Duration::from_secs(cli.timeout))?;

    // Stream into a per-process staging file so a failed or rejected download
    // never leaves a corrupt file under the final timestamped name. The
    // process id keeps concurrent runs from clobbering each other's staging.
    let staging = cli
        .out_dir
        .join(format!("{}.{}.part", cli.base_name, std::process::id()));

    let outcome = (|| -> Result<u64, Box<dyn std::error::Error>> {
        let bytes = download_to_file(&client, &cli.url, &staging)?;
        if bytes == 0 {
            return Err(NroError::EmptyPayload.into());
        }
        // Guard against a truncated or wrong download before publishing.
        let first_line = read_first_line(&staging)?;
        nro::validate_first_line(&first_line)?;
        Ok(bytes)
    })();

    if outcome.is_err() {
        let _ = std::fs::remove_file(&staging);
    }
    let bytes = outcome?;

    // Stamp with the completion time and publish atomically.
    let when = chrono::Utc::now();
    let out_path = nro::default_output_path(&cli.out_dir, &cli.base_name, when);
    std::fs::rename(&staging, &out_path)?;

    Ok((bytes, out_path, when.format(STAMP_FORMAT).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every env var the CLI reads through clap's `env` feature.
    const ENV_KEYS: [&str; 5] = [
        "NRO_WORK_DIR",
        "NRO_BASE_NAME",
        "NRO_EXTENDED_STATS_URL",
        "NRO_EXTENDED_STATS_TIMEOUT_SECS",
        "NRO_KEEP_DAYS",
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
            ("NRO_WORK_DIR", "/tmp/nro-out"),
            ("NRO_BASE_NAME", "custom-stats"),
            ("NRO_KEEP_DAYS", "7"),
        ]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["nro-extended-stats"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.url, "https://mirror.example/stats");
        assert_eq!(cli.timeout, 120);
        assert_eq!(cli.out_dir, PathBuf::from("/tmp/nro-out"));
        assert_eq!(cli.base_name, "custom-stats");
        assert_eq!(cli.keep_days, 7);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN an env timeout and a conflicting CLI flag
        set_env(&[("NRO_EXTENDED_STATS_TIMEOUT_SECS", "120")]);
        // WHEN parsing with an explicit flag
        let cli = Cli::try_parse_from(["nro-extended-stats", "--timeout", "45"]).expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.timeout, 45);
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
        assert_eq!(cli.out_dir, PathBuf::from("work"));
        assert_eq!(cli.base_name, NRO_BASE_NAME);
        assert_eq!(cli.keep_days, taskrun::DEFAULT_KEEP_DAYS);
    }

    #[test]
    #[serial_test::serial(env)]
    fn padded_env_values_are_trimmed() {
        // GIVEN padded url and timeout env values (clap does not trim env)
        set_env(&[
            ("NRO_EXTENDED_STATS_URL", "  https://example.test/stats  "),
            ("NRO_EXTENDED_STATS_TIMEOUT_SECS", " 90 "),
        ]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["nro-extended-stats"]).expect("parse");
        // THEN the parsers trim the padding
        assert_eq!(cli.url, "https://example.test/stats");
        assert_eq!(cli.timeout, 90);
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
}
