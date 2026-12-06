//! Shared plumbing for the `task-bin` CLI binaries.
//!
//! Each binary in `src/bin/` stays thin by leaning on these helpers instead of
//! re-implementing them: a blocking HTTP client builder, a one-shot text fetcher
//! that maps non-success statuses to errors, and an exit-code wrapper that prints
//! `<name>: <error>` on failure. The library already depends on
//! `reqwest`'s `blocking` feature, so nothing new is pulled in here.

use std::error::Error;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use clap::Args;
use db::DbConfig;

/// Upper bound on the bytes [`read_first_line`] will pull from a file, so a
/// newline-less or huge payload can't drive an unbounded allocation. 4 KiB is
/// far beyond any real first record in the payloads these binaries inspect.
const FIRST_LINE_READ_LIMIT: u64 = 4096;

/// Build a blocking HTTP client with the given request timeout.
pub fn http_client(timeout: Duration) -> Result<reqwest::blocking::Client, reqwest::Error> {
    reqwest::blocking::Client::builder()
        .timeout(timeout)
        .build()
}

/// GET a URL and return its body, mapping a non-success status to an error.
pub fn fetch_text(client: &reqwest::blocking::Client, url: &str) -> Result<String, Box<dyn Error>> {
    let response = client.get(url).send()?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("GET {url} failed: HTTP {status}").into());
    }
    response.text().map_err(Into::into)
}

/// GET a URL and stream its body to `path`, creating parent directories as
/// needed, and return the number of bytes written.
///
/// Used for large payloads (the NRO extended stats file is ~57 MB of
/// `application/octet-stream`) where buffering the whole body as a `String`
/// via [`fetch_text`] would be wasteful. The response body is copied straight
/// to disk, so peak memory stays flat regardless of file size.
pub fn download_to_file(
    client: &reqwest::blocking::Client,
    url: &str,
    path: &Path,
) -> Result<u64, Box<dyn Error>> {
    let response = client.get(url).send()?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("GET {url} failed: HTTP {status}").into());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::File::create(path)?;
    let mut reader = response;
    let written = std::io::copy(&mut reader, &mut file)?;
    Ok(written)
}

/// Read the first line of `path` with any trailing CR/LF trimmed.
///
/// The read is capped at [`FIRST_LINE_READ_LIMIT`] bytes and decoded lossily, so
/// a pathological payload with no newline (or invalid UTF-8) can never make
/// this allocate the whole file or fail — the caller's guard simply sees a
/// non-matching first line. Returns an empty string for an empty file, letting
/// callers distinguish "nothing there" from "a first line that is present but
/// wrong".
pub fn read_first_line(path: &Path) -> Result<String, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(file).take(FIRST_LINE_READ_LIMIT);
    let mut buf = Vec::new();
    reader.read_until(b'\n', &mut buf)?;
    let line = String::from_utf8_lossy(&buf);
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Run a fallible closure, returning [`ExitCode::SUCCESS`] on `Ok` and printing
/// `<name>: <error>` to stderr and returning [`ExitCode::FAILURE`] on `Err`.
///
/// Lets each binary's `main` stay a one-liner while still attributing failures to
/// the binary that produced them.
pub fn run_or_exit(name: &str, f: impl FnOnce() -> Result<(), Box<dyn Error>>) -> ExitCode {
    match f() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{name}: {err}");
            ExitCode::FAILURE
        }
    }
}

/// clap value parser: parse a numeric bounded to `min..=max` (open-ended when
/// `max` is `None`), trimming surrounding whitespace and rejecting a blank
/// value.
///
/// **Integer-only — do not instantiate it for `f64`.** The bound checks are
/// `<` and `>`, and `NaN` fails both, so `parse_bounded::<f64>(raw, 0.0,
/// Some(1.0))` *accepts* `NaN` silently. A float flag whose value feeds a
/// safety comparison needs an explicit finiteness check; see
/// `nro-extended-stats`'s `parse_max_stale_deletion_ratio`, which is
/// hand-written for exactly that reason and must not be "deduplicated" into
/// this helper.
///
/// Surrounding whitespace is trimmed so padded env values (`" 500 "`) behave
/// like CLI values — but an *empty* (or whitespace-only) value is an explicit
/// error, never a silent fallback to a default: a blank `NRO_ENQUEUE_BATCH_SIZE=`
/// is a configuration mistake and must surface as one. Shared by the NRO
/// binaries so every numeric flag trims and rejects blanks identically.
pub fn parse_bounded<T>(raw: &str, min: T, max: Option<T>) -> Result<T, String>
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

/// clap value parser for a fraction in `0.0..=1.0` (a delete tolerance or a
/// similar ratio).
///
/// Hand-written rather than routed through [`parse_bounded`] because a ratio
/// has values that parse as `f64` yet must be rejected: `NaN` compares false
/// against everything, which would silently *disable* the guard the value
/// feeds. A blank value is a startup error, not a silent fallback.
pub fn parse_ratio(raw: &str) -> Result<f64, String> {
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

/// clap value parser for a required string: trims surrounding whitespace and
/// rejects an empty/blank value (e.g. a bare `NRO_EXTENDED_STATS_URL=` line),
/// so a forgotten value fails at parse time rather than at use time.
pub fn parse_nonempty(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty value (unset the variable or provide a value)".into());
    }
    Ok(trimmed.to_string())
}

/// Shared database connection flags, flattened into every `task-bin` binary with
/// `#[command(flatten)]`.
///
/// These replace the `db` crate's former `from_env`: the CLI now owns reading
/// `DATABASE_URL` and the `DB_*` pool knobs (through clap's `env` feature, after
/// a local `.env` is loaded via `dotenvy`), so precedence is
/// CLI flag → real env → `.env` file → built-in default. Every value trims
/// surrounding whitespace and rejects a blank — a forgotten value must surface
/// as a startup error, never a silent default.
///
/// [`to_db_config`](Self::to_db_config) turns the parsed flags into a
/// [`db::DbConfig`], or `None` when no connection string was supplied. The
/// queue workers that require a database treat `None` as fatal; the best-effort
/// binaries treat it as "run offline without recording".
#[derive(Debug, Args)]
pub struct DbArgs {
    /// Postgres connection string, e.g. `postgres://user:pass@host:5432/db`.
    /// Env: `DATABASE_URL`. Unset → no database (a blank value is rejected).
    #[arg(long, env = "DATABASE_URL", value_parser = parse_nonempty)]
    pub database_url: Option<String>,

    /// Maximum pooled connections.
    /// Env: `DB_MAX_CONNECTIONS` (1..=1000).
    #[arg(
        long,
        env = "DB_MAX_CONNECTIONS",
        default_value_t = 10,
        value_parser = parse_max_connections
    )]
    pub max_connections: u32,

    /// Minimum idle connections kept warm.
    /// Env: `DB_MIN_CONNECTIONS` (0..=1000).
    #[arg(
        long,
        env = "DB_MIN_CONNECTIONS",
        default_value_t = 0,
        value_parser = parse_min_connections
    )]
    pub min_connections: u32,

    /// Max time (seconds) a checkout waits for a free connection before erroring.
    /// Env: `DB_ACQUIRE_TIMEOUT_SECS` (1..=86400).
    #[arg(
        long,
        env = "DB_ACQUIRE_TIMEOUT_SECS",
        default_value_t = 30,
        value_parser = parse_acquire_timeout_secs
    )]
    pub acquire_timeout_secs: u64,

    /// Max idle (seconds) before a pooled connection is closed.
    /// Env: `DB_IDLE_TIMEOUT_SECS` (1..=86400).
    #[arg(
        long,
        env = "DB_IDLE_TIMEOUT_SECS",
        default_value_t = 600,
        value_parser = parse_idle_timeout_secs
    )]
    pub idle_timeout_secs: u64,

    /// Max lifetime (seconds) of a pooled connection before recycling.
    /// Env: `DB_MAX_LIFETIME_SECS` (1..=86400).
    #[arg(
        long,
        env = "DB_MAX_LIFETIME_SECS",
        default_value_t = 1800,
        value_parser = parse_max_lifetime_secs
    )]
    pub max_lifetime_secs: u64,
}

impl DbArgs {
    /// Build a [`db::DbConfig`] from the parsed flags, or `None` when no
    /// connection string was supplied. A blank value never reaches here — the
    /// `parse_nonempty` parser rejects it at parse time — so `None` means the
    /// variable was genuinely unset.
    pub fn to_db_config(&self) -> Option<DbConfig> {
        let url = self.database_url.clone()?;
        Some(DbConfig {
            url,
            max_connections: self.max_connections,
            min_connections: self.min_connections,
            acquire_timeout_secs: self.acquire_timeout_secs,
            idle_timeout_secs: self.idle_timeout_secs,
            max_lifetime_secs: self.max_lifetime_secs,
        })
    }
}

/// clap value parser for `--max-connections` / `DB_MAX_CONNECTIONS`.
fn parse_max_connections(raw: &str) -> Result<u32, String> {
    parse_bounded(raw, 1u32, Some(1000))
}

/// clap value parser for `--min-connections` / `DB_MIN_CONNECTIONS`.
fn parse_min_connections(raw: &str) -> Result<u32, String> {
    parse_bounded(raw, 0u32, Some(1000))
}

/// clap value parser for `--acquire-timeout-secs` / `DB_ACQUIRE_TIMEOUT_SECS`.
fn parse_acquire_timeout_secs(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(86_400))
}

/// clap value parser for `--idle-timeout-secs` / `DB_IDLE_TIMEOUT_SECS`.
fn parse_idle_timeout_secs(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(86_400))
}

/// clap value parser for `--max-lifetime-secs` / `DB_MAX_LIFETIME_SECS`.
fn parse_max_lifetime_secs(raw: &str) -> Result<u64, String> {
    parse_bounded(raw, 1u64, Some(86_400))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use super::*;

    #[test]
    fn run_or_exit_returns_success_on_ok() {
        // GIVEN a closure that succeeds
        // WHEN wrapped
        let code = run_or_exit("test-bin", || Ok(()));
        // THEN the exit code is success
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[test]
    fn run_or_exit_returns_failure_on_err() {
        // GIVEN a closure that fails with a boxed error
        // WHEN wrapped
        let code = run_or_exit("test-bin", || Err("boom".into()));
        // THEN the exit code is failure
        assert_eq!(code, ExitCode::FAILURE);
    }

    #[test]
    fn http_client_builds_with_timeout() {
        // GIVEN a timeout
        // WHEN a client is built
        let client = http_client(Duration::from_secs(5));
        // THEN it builds without error
        assert!(client.is_ok());
    }

    /// Write `content` to a uniquely-named temp file and return its path.
    fn temp_file(content: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "task-bin-cli-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("payload");
        std::fs::write(&path, content).expect("write temp file");
        path
    }

    #[test]
    fn read_first_line_trims_crlf() {
        // GIVEN a file whose first line ends with CRLF
        let path = temp_file(b"first\r\nsecond\r\n");
        // WHEN the first line is read
        let line = read_first_line(&path).expect("read");
        // THEN the trailing CR/LF is trimmed and only the first line returns
        assert_eq!(line, "first");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn read_first_line_handles_no_trailing_newline() {
        // GIVEN a single line with no trailing newline
        let path = temp_file(b"only-line");
        // WHEN read
        let line = read_first_line(&path).expect("read");
        // THEN the whole line is returned
        assert_eq!(line, "only-line");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn read_first_line_returns_empty_for_empty_file() {
        // GIVEN an empty file
        let path = temp_file(b"");
        // WHEN read
        let line = read_first_line(&path).expect("read");
        // THEN an empty string is returned (distinguishing "nothing there")
        assert_eq!(line, "");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn read_first_line_caps_a_newlineless_huge_payload() {
        // GIVEN a payload with no newline, larger than the read cap
        let path = temp_file(&vec![b'x'; 100_000]);
        // WHEN the first line is read
        let line = read_first_line(&path).expect("read");
        // THEN it is bounded to the cap rather than the whole file
        assert_eq!(line.len(), 4096);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn parse_bounded_accepts_in_range_and_trims() {
        // GIVEN an in-range value with surrounding whitespace
        // WHEN parsed with bounds 1..=100
        let v = parse_bounded(" 42 ", 1u64, Some(100)).expect("parse");
        // THEN the padding is trimmed and the value returned
        assert_eq!(v, 42);
    }

    #[test]
    fn parse_bounded_rejects_out_of_range() {
        // GIVEN values below the min and above the max
        // THEN each is rejected with a reason
        assert!(
            parse_bounded("0", 1u64, Some(100))
                .unwrap_err()
                .contains("below minimum")
        );
        assert!(
            parse_bounded("101", 1u64, Some(100))
                .unwrap_err()
                .contains("above maximum")
        );
    }

    #[test]
    fn parse_bounded_open_upper_rejects_only_below_min() {
        // GIVEN an open-ended upper bound
        // THEN a large value passes but a sub-minimum fails
        assert_eq!(parse_bounded("999999", 1u64, None).expect("parse"), 999999);
        assert!(parse_bounded("0", 1u64, None).is_err());
    }

    #[test]
    fn parse_bounded_rejects_blank_and_non_numeric() {
        // GIVEN a blank and a non-numeric value
        // THEN both are rejected (blank never silently defaults)
        assert!(
            parse_bounded("   ", 1u64, None)
                .unwrap_err()
                .contains("empty value")
        );
        assert!(
            parse_bounded("abc", 1u64, None)
                .unwrap_err()
                .contains("not a valid integer")
        );
    }

    #[test]
    fn parse_nonempty_trims_and_rejects_blank() {
        // GIVEN a padded value and a blank value
        // THEN the padded value is trimmed and the blank is rejected
        assert_eq!(
            parse_nonempty("  https://example.test  ").expect("parse"),
            "https://example.test"
        );
        assert!(parse_nonempty("   ").unwrap_err().contains("empty value"));
    }

    // --- DbArgs (shared database connection flags) -------------------------

    /// A minimal `Parser` wrapper so the flattened [`DbArgs`] can be exercised
    /// on its own.
    #[derive(Debug, clap::Parser)]
    struct DbTestCli {
        #[command(flatten)]
        db: DbArgs,
    }

    /// Every env var [`DbArgs`] reads through clap's `env` feature.
    const DB_ENV_KEYS: [&str; 6] = [
        "DATABASE_URL",
        "DB_MAX_CONNECTIONS",
        "DB_MIN_CONNECTIONS",
        "DB_ACQUIRE_TIMEOUT_SECS",
        "DB_IDLE_TIMEOUT_SECS",
        "DB_MAX_LIFETIME_SECS",
    ];

    /// Clear every DB env var. Each env-touching test calls this first (via
    /// `set_db_env` or directly) so a panicking test's leftovers can't leak.
    fn clear_db_env() {
        for key in DB_ENV_KEYS {
            // SAFETY: every test that reads or mutates the environment carries
            // `#[serial(env)]`, so no two env-touching tests run concurrently
            // and no other thread reads the environment while these mutate.
            unsafe { std::env::remove_var(key) };
        }
    }

    fn set_db_env(pairs: &[(&str, &str)]) {
        clear_db_env();
        for (key, value) in pairs {
            // SAFETY: see `clear_db_env` — all env mutation is under `serial(env)`.
            unsafe { std::env::set_var(key, value) };
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn to_db_config_is_none_when_url_unset() {
        // GIVEN no connection string anywhere
        clear_db_env();
        // WHEN parsing with no flags
        let cli = DbTestCli::try_parse_from(["test"]).expect("parse");
        // THEN there is no database config (the offline / not-required case)
        assert!(cli.db.to_db_config().is_none());
    }

    #[test]
    #[serial_test::serial(env)]
    fn to_db_config_uses_defaults_when_only_url_set() {
        // GIVEN only a connection string
        set_db_env(&[("DATABASE_URL", "postgres://h/db")]);
        // WHEN parsing
        let cfg = DbTestCli::try_parse_from(["test"])
            .expect("parse")
            .db
            .to_db_config()
            .expect("config");
        // THEN the url is set and the knobs are the built-in defaults
        assert_eq!(cfg.url, "postgres://h/db");
        assert_eq!(cfg.max_connections, 10);
        assert_eq!(cfg.min_connections, 0);
        assert_eq!(cfg.acquire_timeout_secs, 30);
        assert_eq!(cfg.idle_timeout_secs, 600);
        assert_eq!(cfg.max_lifetime_secs, 1800);
    }

    #[test]
    #[serial_test::serial(env)]
    fn to_db_config_applies_flag_overrides() {
        // GIVEN every flag supplied on the command line
        clear_db_env();
        let cfg = DbTestCli::try_parse_from([
            "test",
            "--database-url",
            "postgres://h/db",
            "--max-connections",
            "50",
            "--min-connections",
            "5",
            "--acquire-timeout-secs",
            "15",
            "--idle-timeout-secs",
            "300",
            "--max-lifetime-secs",
            "900",
        ])
        .expect("parse")
        .db
        .to_db_config()
        .expect("config");
        // THEN every value is carried into the config
        assert_eq!(cfg.url, "postgres://h/db");
        assert_eq!(cfg.max_connections, 50);
        assert_eq!(cfg.min_connections, 5);
        assert_eq!(cfg.acquire_timeout_secs, 15);
        assert_eq!(cfg.idle_timeout_secs, 300);
        assert_eq!(cfg.max_lifetime_secs, 900);
    }

    #[test]
    #[serial_test::serial(env)]
    fn cli_database_url_flag_overrides_env() {
        // GIVEN a connection string in the env and a conflicting flag
        set_db_env(&[("DATABASE_URL", "postgres://env/db")]);
        // WHEN parsing with an explicit flag
        let cli = DbTestCli::try_parse_from(["test", "--database-url", "postgres://cli/db"])
            .expect("parse");
        // THEN the CLI wins (clap's env precedence)
        assert_eq!(cli.db.database_url.as_deref(), Some("postgres://cli/db"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn padded_db_env_is_trimmed() {
        // GIVEN padded url and knob env values (clap does not trim env)
        set_db_env(&[
            ("DATABASE_URL", "  postgres://h/db  "),
            ("DB_MAX_CONNECTIONS", " 42 "),
        ]);
        // WHEN parsing
        let cfg = DbTestCli::try_parse_from(["test"])
            .expect("parse")
            .db
            .to_db_config()
            .expect("config");
        // THEN the parsers trim the padding
        assert_eq!(cfg.url, "postgres://h/db");
        assert_eq!(cfg.max_connections, 42);
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_database_url_env_is_rejected() {
        // GIVEN a blank DATABASE_URL (a forgotten value)
        set_db_env(&[("DATABASE_URL", "   ")]);
        // WHEN parsing
        let err = DbTestCli::try_parse_from(["test"]).expect_err("blank url must fail");
        // THEN it is an explicit validation error, not a silent offline fallback
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn blank_db_knob_env_is_rejected() {
        // GIVEN a blank DB_MAX_CONNECTIONS
        set_db_env(&[("DB_MAX_CONNECTIONS", "")]);
        // WHEN parsing
        let err = DbTestCli::try_parse_from(["test"]).expect_err("blank knob must fail");
        // THEN the bounded parser rejects it rather than defaulting
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("empty value"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn out_of_range_db_knob_env_is_rejected() {
        // GIVEN an over-max DB_MAX_CONNECTIONS
        set_db_env(&[("DB_MAX_CONNECTIONS", "2000")]);
        // WHEN parsing
        let err = DbTestCli::try_parse_from(["test"]).expect_err("over max must fail");
        // THEN the bounded parser rejects it
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(err.to_string().contains("above maximum"));
    }
}
