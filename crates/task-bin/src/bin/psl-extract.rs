//! `psl-extract` — download the Public Suffix List and the IANA RDAP bootstrap,
//! then emit three committed artifacts:
//!
//! 1. the compact, RDAP-gated, `>= --min-labels` suffix list (the original
//!    `psl_2plus.txt`),
//! 2. the **full** ICANN public suffix list (all labels, wildcards and
//!    exceptions; not RDAP-gated) — the authoritative source for eTLD+1, and
//! 3. the **RDAP-covered TLD set** — the positive signal for whether a TLD has
//!    RDAP service (a TLD absent here, e.g. `de`, has none).
//!
//! The full ICANN list is also persisted to the `psl_entries` table with a
//! `has_rdap` flag marking whether each entry's TLD is covered by the IANA RDAP
//! bootstrap, so non-RDAP TLDs are retained and explicitly marked rather than
//! dropped.
//!
//! The heavy lifting lives in the `task_bin` library; this binary is a thin CLI
//! that downloads the payloads, runs the extract/filter/render pipeline, and
//! writes the results to disk for `include_str!` by a consuming crate.
//!
//! **Every flag is also readable from the environment** (clap's `env` feature,
//! after a local `.env` is loaded via `dotenvy`), so precedence is
//! CLI flag → real env → `.env` file → built-in default. The whole namespace is
//! binary-specific (`PSL_EXTRACT_*`): the two source URLs, the request timeout,
//! the minimum label count, the three output paths and the run-retention
//! (`PSL_EXTRACT_KEEP_DAYS`). A blank value for a URL, timeout, min-labels or
//! keep-days flag is an explicit startup error rather than a silent fallback —
//! unset the variable to use the default.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use db::psl::{self, NewPslEntry};
use db::task_runs;
use task_bin::cli::{DbArgs, fetch_text, http_client, parse_bounded, parse_nonempty, run_or_exit};
use task_bin::psl::{
    PSL_URL, RDAP_BOOTSTRAP_URL, extract_icann, filter_by_rdap, filter_entries, rdap_publication,
    rdap_tlds, render, render_icann_psl, render_rdap_tlds,
};
use task_bin::taskrun;

/// Default request timeout in seconds for the PSL and RDAP bootstrap downloads.
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// The `task_runs` task name this binary records under.
const TASK_NAME: &str = "psl-extract";

/// Download the Public Suffix List and emit a compact ICANN-only suffix list.
#[derive(Debug, Parser)]
#[command(name = "psl-extract", version, about)]
struct Cli {
    /// Output path for the generated artifact (relative to the current directory).
    /// Env: `PSL_EXTRACT_OUT`.
    #[arg(long, env = "PSL_EXTRACT_OUT", default_value = "work/psl_2plus.txt")]
    out: PathBuf,

    /// Output path for the full ICANN public suffix list (all labels, wildcards
    /// and exceptions; not RDAP-gated).
    /// Env: `PSL_EXTRACT_PSL_OUT`.
    #[arg(
        long,
        env = "PSL_EXTRACT_PSL_OUT",
        default_value = "work/icann_psl.txt"
    )]
    psl_out: PathBuf,

    /// Output path for the RDAP-covered TLD set.
    /// Env: `PSL_EXTRACT_RDAP_OUT`.
    #[arg(
        long,
        env = "PSL_EXTRACT_RDAP_OUT",
        default_value = "work/rdap_tlds.txt"
    )]
    rdap_out: PathBuf,

    /// Minimum number of dot-separated labels an entry must have to be kept.
    /// Env: `PSL_EXTRACT_MIN_LABELS` (>= 1).
    #[arg(
        long,
        env = "PSL_EXTRACT_MIN_LABELS",
        default_value_t = 2,
        value_parser = parse_min_labels
    )]
    min_labels: usize,

    /// Source URL of the Public Suffix List `.dat` payload.
    /// Env: `PSL_EXTRACT_URL` (a blank value is rejected).
    #[arg(
        long,
        env = "PSL_EXTRACT_URL",
        default_value = PSL_URL,
        value_parser = parse_nonempty
    )]
    url: String,

    /// Source URL of the IANA RDAP bootstrap file used to gate TLDs.
    /// Env: `PSL_EXTRACT_RDAP_URL` (a blank value is rejected).
    #[arg(
        long,
        env = "PSL_EXTRACT_RDAP_URL",
        default_value = RDAP_BOOTSTRAP_URL,
        value_parser = parse_nonempty
    )]
    rdap_url: String,

    /// Request timeout in seconds for the PSL and RDAP bootstrap downloads.
    /// Env: `PSL_EXTRACT_TIMEOUT_SECS` (>= 1).
    #[arg(
        long,
        env = "PSL_EXTRACT_TIMEOUT_SECS",
        default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = parse_timeout_secs
    )]
    timeout: u64,

    /// Days of this task's own completed/failed run history to keep; older
    /// terminal runs are pruned at startup. Recording is best-effort: with no
    /// `DATABASE_URL` configured the binary runs exactly as before.
    /// Env: `PSL_EXTRACT_KEEP_DAYS` (>= 1).
    #[arg(
        long,
        env = "PSL_EXTRACT_KEEP_DAYS",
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

/// clap value parser for `--min-labels` / `PSL_EXTRACT_MIN_LABELS` (>= 1).
fn parse_min_labels(raw: &str) -> Result<usize, String> {
    parse_bounded(raw, 1usize, None)
}

/// clap value parser for `--timeout` / `PSL_EXTRACT_TIMEOUT_SECS` (>= 1).
fn parse_timeout_secs(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, None)
}

/// clap value parser for `--keep-days` / `PSL_EXTRACT_KEEP_DAYS` (>= 1).
fn parse_keep_days(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, None)
}

fn main() -> ExitCode {
    // Load `.env` before clap reads the environment so the `PSL_EXTRACT_*`
    // vars reach the `env` feature. Best-effort: a missing `.env` is normal
    // in production, where real env vars are injected instead.
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    run_or_exit("psl-extract", || run(&cli))
}

/// Run the download → extract → filter → render → write pipeline, recording
/// the outcome in `task_runs` best-effort (a no-op with no database).
fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let rec = taskrun::SyncRecorder::begin(TASK_NAME, cli.keep_days, cli.db_args.to_db_config());
    match extract(cli, &rec) {
        Ok(summary) => {
            let detail = serde_json::json!({
                "gated_entries": summary.gated,
                "full_entries": summary.full,
                "rdap_tlds": summary.tlds,
                "dropped": summary.dropped,
                "rdap_covered": summary.rdap_covered,
                "non_rdap": summary.non_rdap,
                "psl_rows": summary.psl_rows,
                "min_labels": cli.min_labels,
                "source_version": summary.version,
                "source_commit": summary.commit,
                "rdap_published": summary.publication,
            })
            .to_string();
            rec.finish(task_runs::TaskRunStatus::Completed, &detail, None);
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

/// The counts and provenance of a successful extract, for the run detail and
/// the console report.
struct Summary {
    gated: usize,
    full: usize,
    tlds: usize,
    dropped: usize,
    rdap_covered: usize,
    non_rdap: usize,
    psl_rows: u64,
    version: String,
    commit: String,
    publication: String,
}

/// The download → extract → filter → render → write pipeline proper.
///
/// `rec` supplies the recorder's database connection (when one is configured) so
/// the full ICANN list can also be persisted to `psl_entries` best-effort,
/// alongside the committed file artifacts.
fn extract(cli: &Cli, rec: &taskrun::SyncRecorder) -> Result<Summary, Box<dyn std::error::Error>> {
    let client = http_client(Duration::from_secs(cli.timeout))?;

    let dat = fetch_text(&client, &cli.url)?;
    let extracted = extract_icann(&dat)?;
    let by_labels = filter_entries(&extracted.entries, cli.min_labels);
    if by_labels.is_empty() {
        return Err(format!(
            "no entries with >= {} labels; refusing to write an empty artifact",
            cli.min_labels
        )
        .into());
    }

    let rdap_json = fetch_text(&client, &cli.rdap_url)?;
    let tlds = rdap_tlds(&rdap_json).map_err(|e| format!("{}: {e}", cli.rdap_url))?;
    let entries = filter_by_rdap(&by_labels, &tlds);
    if entries.is_empty() {
        return Err(
            "no entries survive the RDAP bootstrap filter; refusing to write an empty artifact"
                .into(),
        );
    }
    let dropped = by_labels.len() - entries.len();

    // 1. The compact, RDAP-gated, >= min-labels artifact (original purpose).
    let gated_text = render(&extracted, cli.min_labels, &entries);
    write_artifact(&cli.out, &gated_text)?;

    // 2. The full ICANN PSL (all labels, wildcards, exceptions) — the
    //    authoritative source for eTLD+1, independent of RDAP coverage.
    let full = filter_entries(&extracted.entries, 1);
    let psl_text = render_icann_psl(&extracted, &full);
    write_artifact(&cli.psl_out, &psl_text)?;

    // 3. The RDAP-covered TLD set — the positive signal for "is this TLD in
    //    RDAP" (a TLD absent here, e.g. `de`, has no RDAP service).
    let publication = rdap_publication(&rdap_json).map_err(|e| format!("{}: {e}", cli.rdap_url))?;
    let tlds_text = render_rdap_tlds(&tlds, &publication);
    write_artifact(&cli.rdap_out, &tlds_text)?;

    // 4. Best-effort persistence of the full ICANN list into `psl_entries`, so
    //    the database can answer "is this domain within the scope of a public
    //    suffix". Each row is marked `has_rdap` by whether its (db-normalised)
    //    TLD is in the bootstrap set, so non-RDAP TLDs are retained and flagged
    //    rather than dropped. The covered count is read off the same marked
    //    entries that are written, so the report and the flag never diverge.
    //    Reuses the recorder's connection/runtime; a no-op when no database is
    //    configured, and a failure here never fails the run.
    let marked = mark_rdap(&full, &tlds);
    let rdap_covered = marked.iter().filter(|e| e.has_rdap).count();
    let non_rdap = marked.len() - rdap_covered;
    let persisted = persist_psl(rec, &marked, &extracted.version, &extracted.commit);

    println!(
        "wrote {} entries (>= {} labels, RDAP-gated) to {}",
        entries.len(),
        cli.min_labels,
        cli.out.display()
    );
    println!(
        "wrote {} full ICANN entries to {}",
        full.len(),
        cli.psl_out.display()
    );
    println!(
        "wrote {} RDAP-covered TLDs to {}",
        tlds.len(),
        cli.rdap_out.display()
    );
    println!("  source version: {}", extracted.version);
    println!("  source commit:  {}", extracted.commit);
    println!(
        "  rdap bootstrap: {} (published {publication})",
        cli.rdap_url
    );
    println!("  dropped by RDAP filter: {dropped}");
    match persisted {
        Persisted::Inserted(n) => println!("  persisted {n} PSL rows to psl_entries"),
        Persisted::Skipped => println!("  PSL database persistence skipped (no database)"),
        Persisted::Failed => println!("  PSL database persistence failed (see warnings above)"),
    }
    println!("  of which RDAP-covered: {rdap_covered}, non-RDAP: {non_rdap}");

    Ok(Summary {
        gated: entries.len(),
        full: full.len(),
        tlds: tlds.len(),
        dropped,
        rdap_covered,
        non_rdap,
        psl_rows: persisted.rows(),
        version: extracted.version.clone(),
        commit: extracted.commit.clone(),
        publication,
    })
}

/// Outcome of the best-effort `psl_entries` persistence step.
enum Persisted {
    /// Rows written; carries the inserted count.
    Inserted(u64),
    /// No database configured (recording disabled) — nothing attempted.
    Skipped,
    /// A database was present but the write failed or timed out.
    Failed,
}

impl Persisted {
    /// The number of rows persisted (0 unless [`Persisted::Inserted`]).
    fn rows(&self) -> u64 {
        match self {
            Persisted::Inserted(n) => *n,
            Persisted::Skipped | Persisted::Failed => 0,
        }
    }
}

/// Upper bound on the `psl_entries` replace write, so a stalled server cannot
/// hang the binary after the file artifacts are already written.
const PSL_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Mark each full-list line as RDAP-covered or not by parsing it into a
/// [`NewPslEntry`] and setting `has_rdap` from whether its (db-normalised) TLD
/// is in the bootstrap set.
///
/// The bootstrap contains only ASCII A-labels, and `NewPslEntry::from_entry`
/// normalises the entry's TLD to a canonical A-label via `idna`, so the two
/// sides of the membership test are guaranteed to be in the same canonical form
/// — a Unicode TLD like `рф` matches the bootstrap's `xn--p1ai` spelling.
/// Lines that fail to parse are dropped (with a warning), mirroring the previous
/// behaviour inside `persist_psl`.
fn mark_rdap(full: &[String], tlds: &HashSet<String>) -> Vec<NewPslEntry> {
    let entries: Vec<NewPslEntry> = full
        .iter()
        .filter_map(|line| NewPslEntry::from_entry(line))
        .map(|mut e| {
            e.has_rdap = tlds.contains(&e.tld);
            e
        })
        .collect();
    if entries.len() != full.len() {
        eprintln!(
            "warn: {} of {} PSL lines failed to parse and were not persisted",
            full.len() - entries.len(),
            full.len()
        );
    }
    entries
}

/// Persist the marked ICANN entries into `psl_entries` via the recorder's
/// connection.
///
/// Best-effort: [`Persisted::Skipped`] when no database is configured,
/// [`Persisted::Failed`] (with a logged reason) when the write errors or times
/// out — the file artifacts are the committed source of truth and the run must
/// not fail because the optional database write did.
fn persist_psl(
    rec: &taskrun::SyncRecorder,
    entries: &[NewPslEntry],
    list_version: &str,
    list_commit: &str,
) -> Persisted {
    let Some(db) = rec.db() else {
        return Persisted::Skipped;
    };
    // The `tokio::time::timeout` future must be constructed *inside* the
    // recorder's runtime: `timeout()` registers with the timer driver at
    // construction (`Sleep::new_timeout` → `Handle::current()`), which panics
    // with "there is no reactor running" if built in this synchronous context.
    // Wrapping in `async {}` defers construction until `block_on` enters the
    // runtime — the same pattern `SyncRecorder::begin` uses.
    match rec.block_on(async {
        tokio::time::timeout(
            PSL_WRITE_TIMEOUT,
            psl::replace_all(db, entries, list_version, list_commit),
        )
        .await
    }) {
        Some(Ok(Ok(n))) => Persisted::Inserted(n),
        Some(Ok(Err(err))) => {
            eprintln!("warn: psl_entries replace failed: {err}");
            Persisted::Failed
        }
        Some(Err(_elapsed)) => {
            eprintln!("warn: psl_entries replace timed out after {PSL_WRITE_TIMEOUT:?}");
            Persisted::Failed
        }
        // No runtime (recording disabled) — treat as skipped.
        None => Persisted::Skipped,
    }
}

/// Create the parent directory if needed and write `text` to `path`.
fn write_artifact(path: &Path, text: &str) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use db::DbConfig;
    use db::testutil::fresh_db;

    /// Every env var the CLI reads through clap's `env` feature.
    const ENV_KEYS: [&str; 8] = [
        "PSL_EXTRACT_OUT",
        "PSL_EXTRACT_PSL_OUT",
        "PSL_EXTRACT_RDAP_OUT",
        "PSL_EXTRACT_MIN_LABELS",
        "PSL_EXTRACT_URL",
        "PSL_EXTRACT_RDAP_URL",
        "PSL_EXTRACT_TIMEOUT_SECS",
        "PSL_EXTRACT_KEEP_DAYS",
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
    fn env_supplies_values_when_no_flags_given() {
        // GIVEN the env vars set and no CLI flags
        set_env(&[
            ("PSL_EXTRACT_OUT", "/tmp/psl_2plus.txt"),
            ("PSL_EXTRACT_PSL_OUT", "/tmp/icann_psl.txt"),
            ("PSL_EXTRACT_RDAP_OUT", "/tmp/rdap_tlds.txt"),
            ("PSL_EXTRACT_MIN_LABELS", "3"),
            ("PSL_EXTRACT_URL", "https://mirror.example/psl.dat"),
            ("PSL_EXTRACT_RDAP_URL", "https://mirror.example/rdap.json"),
            ("PSL_EXTRACT_TIMEOUT_SECS", "90"),
            ("PSL_EXTRACT_KEEP_DAYS", "7"),
        ]);
        // WHEN parsing with no arguments
        let cli = Cli::try_parse_from(["psl-extract"]).expect("parse");
        // THEN the values come from the environment
        assert_eq!(cli.out, PathBuf::from("/tmp/psl_2plus.txt"));
        assert_eq!(cli.psl_out, PathBuf::from("/tmp/icann_psl.txt"));
        assert_eq!(cli.rdap_out, PathBuf::from("/tmp/rdap_tlds.txt"));
        assert_eq!(cli.min_labels, 3);
        assert_eq!(cli.url, "https://mirror.example/psl.dat");
        assert_eq!(cli.rdap_url, "https://mirror.example/rdap.json");
        assert_eq!(cli.timeout, 90);
        assert_eq!(cli.keep_days, 7);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_flags_override_env() {
        // GIVEN env values and conflicting CLI flags
        set_env(&[
            ("PSL_EXTRACT_TIMEOUT_SECS", "90"),
            ("PSL_EXTRACT_MIN_LABELS", "3"),
        ]);
        // WHEN parsing with explicit flags
        let cli = Cli::try_parse_from(["psl-extract", "--timeout", "45", "--min-labels", "5"])
            .expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.timeout, 45);
        assert_eq!(cli.min_labels, 5);
    }

    #[test]
    #[serial_test::serial(env)]
    fn built_in_defaults_apply_when_env_unset() {
        // GIVEN no env and no flags
        clear_env();
        // WHEN parsing
        let cli = Cli::try_parse_from(["psl-extract"]).expect("parse");
        // THEN the built-in defaults hold
        assert_eq!(cli.out, PathBuf::from("work/psl_2plus.txt"));
        assert_eq!(cli.psl_out, PathBuf::from("work/icann_psl.txt"));
        assert_eq!(cli.rdap_out, PathBuf::from("work/rdap_tlds.txt"));
        assert_eq!(cli.min_labels, 2);
        assert_eq!(cli.url, PSL_URL);
        assert_eq!(cli.rdap_url, RDAP_BOOTSTRAP_URL);
        assert_eq!(cli.timeout, DEFAULT_TIMEOUT_SECS);
        assert_eq!(cli.keep_days, taskrun::DEFAULT_KEEP_DAYS);
    }

    #[test]
    #[serial_test::serial(env)]
    fn padded_env_values_are_trimmed() {
        // GIVEN padded url, timeout and min-labels env values (clap does not
        // trim env values)
        set_env(&[
            ("PSL_EXTRACT_URL", "  https://example.test/psl.dat  "),
            ("PSL_EXTRACT_TIMEOUT_SECS", " 90 "),
            ("PSL_EXTRACT_MIN_LABELS", " 4 "),
        ]);
        // WHEN parsing
        let cli = Cli::try_parse_from(["psl-extract"]).expect("parse");
        // THEN the parsers trim the padding
        assert_eq!(cli.url, "https://example.test/psl.dat");
        assert_eq!(cli.timeout, 90);
        assert_eq!(cli.min_labels, 4);
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_url_env_is_rejected() {
        // GIVEN a blank PSL_EXTRACT_URL (a forgotten value)
        set_env(&[("PSL_EXTRACT_URL", "   ")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["psl-extract"]).expect_err("blank url must fail");
        // THEN it is an explicit validation error, not a silent default
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_timeout_env_is_rejected() {
        // GIVEN a blank PSL_EXTRACT_TIMEOUT_SECS
        set_env(&[("PSL_EXTRACT_TIMEOUT_SECS", "")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["psl-extract"]).expect_err("blank timeout must fail");
        // THEN it is rejected rather than silently defaulting
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn below_min_timeout_env_is_rejected() {
        // GIVEN a zero PSL_EXTRACT_TIMEOUT_SECS
        set_env(&[("PSL_EXTRACT_TIMEOUT_SECS", "0")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["psl-extract"]).expect_err("zero timeout must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("below minimum"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn below_min_min_labels_env_is_rejected() {
        // GIVEN a zero min-labels value
        set_env(&[("PSL_EXTRACT_MIN_LABELS", "0")]);
        // WHEN parsing
        let err = Cli::try_parse_from(["psl-extract"]).expect_err("zero min-labels must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("below minimum"));
    }

    /// Regression test for the `psl-extract` panic
    /// *"there is no reactor running, must be called from the context of a
    /// Tokio 1.x runtime"*.
    ///
    /// `persist_psl` wraps its DB write in `tokio::time::timeout`, whose
    /// construction registers with the timer driver (`Sleep::new_timeout` ->
    /// `Handle::current()`). Built as a *direct* argument to
    /// `SyncRecorder::block_on` that happens in the synchronous caller and
    /// panics; the fix defers construction into an `async` block so it runs
    /// once `block_on` has entered the runtime.
    ///
    /// `SyncRecorder::block_on` asserts it is never called from an async
    /// context, so the recorder and `persist_psl` run on a dedicated OS
    /// thread while this test's own runtime only spins up — and keeps alive —
    /// the throwaway Postgres the recorder connects to. Reverting the fix makes
    /// the spawned thread panic, which surfaces here as a join failure.
    #[tokio::test]
    async fn persist_psl_writes_rows_without_reactor_panic() {
        // GIVEN a throwaway Postgres with the schema migrated
        let ctx = fresh_db().await;
        let url = ctx.url.clone();

        // WHEN the marked ICANN list is persisted through the synchronous
        // recorder, off the async runtime (exactly as the real binary does)
        let handle = std::thread::spawn(move || {
            let config = DbConfig {
                url,
                ..DbConfig::default()
            };
            let rec = taskrun::SyncRecorder::begin("psl-extract-test", 30, Some(config));
            let full = ["com".to_string(), "co.uk".to_string(), "*.ck".to_string()];
            let tlds: HashSet<String> = ["com".to_string(), "uk".to_string()].into_iter().collect();
            let marked = mark_rdap(&full, &tlds);
            let covered = marked.iter().filter(|e| e.has_rdap).count();
            (persist_psl(&rec, &marked, "v-test", "commit-test"), covered)
        });
        let (persisted, covered) = handle
            .join()
            .expect("persist_psl panicked — the timeout is built outside the runtime again");

        // THEN every valid entry is inserted (no skip, no failure)
        match persisted {
            Persisted::Inserted(n) => assert_eq!(n, 3, "expected all three entries persisted"),
            Persisted::Skipped => panic!("persistence skipped: recorder had no database"),
            Persisted::Failed => panic!("persistence failed (see warnings above)"),
        }
        // AND the RDAP-covered count matches what `mark_rdap` set (com + co.uk
        // are covered; *.ck's TLD `ck` is not in the set).
        assert_eq!(covered, 2, "two of three entries should be RDAP-covered");
    }

    #[test]
    fn mark_rdap_sets_flag_from_normalised_tld() {
        // GIVEN a bootstrap set of ASCII A-labels and entries whose TLDs are
        // partly covered, including a Unicode TLD that must match via punycode
        let tlds: HashSet<String> = ["com".to_string(), "uk".to_string(), "xn--p1ai".to_string()]
            .into_iter()
            .collect();
        let full: Vec<String> = ["com", "co.uk", "*.ck", "a.рф", "xn--p1ai"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // WHEN the entries are marked
        let marked = mark_rdap(&full, &tlds);
        // THEN each entry's flag reflects whether its normalised TLD is covered,
        // and the Unicode entry matches the bootstrap's A-label spelling
        let flags: Vec<(&str, bool)> = marked
            .iter()
            .map(|e| (e.entry.as_str(), e.has_rdap))
            .collect();
        assert_eq!(
            flags,
            vec![
                ("com", true),
                ("co.uk", true),
                ("*.ck", false),
                ("a.рф", true),
                ("xn--p1ai", true),
            ]
        );
    }

    #[test]
    fn mark_rdap_drops_unparseable_lines() {
        // GIVEN a list with one malformed line (empty label)
        let tlds: HashSet<String> = ["com".to_string()].into_iter().collect();
        let full: Vec<String> = vec!["com".to_string(), "a..b".to_string()];
        // WHEN marked
        let marked = mark_rdap(&full, &tlds);
        // THEN only the parseable entry survives, and it is covered
        assert_eq!(marked.len(), 1);
        assert_eq!(marked[0].entry, "com");
        assert!(marked[0].has_rdap);
    }
}
