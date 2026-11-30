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

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use db::task_runs;
use task_bin::cli::{download_to_file, http_client, read_first_line, run_or_exit};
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
#[derive(Parser)]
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
    #[arg(long, default_value = NRO_EXTENDED_STATS_URL)]
    url: String,

    /// Request timeout in seconds (the file is ~57 MB).
    #[arg(
        long,
        default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(1..)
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
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    keep_days: u64,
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
    let rec = taskrun::SyncRecorder::begin(TASK_NAME, cli.keep_days);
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
