//! Daily RFC 8805 CSV export of the contained geofeed set.
//!
//! Writes every distinct `claim = 'contained'` prefix (via
//! [`db::geofeed::list_contained`]) to `geofeed-YYYY-MM-DD.csv` in the
//! export directory, then prunes dated files past the retention window.
//! The body streams to a per-process `.part` file and the rename into place
//! is the commit point, so a reader (the Geofeeds app) never sees a
//! partial file.
//!
//! Each committed CSV is paired with a `geofeed-YYYY-MM-DD.meta.json`
//! manifest — the publication record the Geofeeds app reads to decide
//! what to link and how to label it. A day without a readable manifest is
//! not published. Commentary: `crates/task-bin/src/README.md#geofeed-export`.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Days, NaiveDate, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use db::Db;
use db::geofeed::{self, ContainedEntryRow};

/// Base name of the exported file (`geofeed-<date>.csv`).
pub const EXPORT_BASE: &str = "geofeed";

/// File extension of the exported file.
pub const EXPORT_SUFFIX: &str = ".csv";

/// Suffix of the manifest written beside each daily CSV. Deliberately not
/// a `.csv`, so the app's export validator can never serve it over HTTP.
pub const SIDECAR_SUFFIX: &str = ".meta.json";

/// On-disk date format in the filename (ISO calendar date, filesystem-safe).
pub const DATE_FORMAT: &str = "%Y-%m-%d";

/// Default retention for old exported files (days, including the newest).
pub const DEFAULT_KEEP_DAYS: u64 = 7;

/// Default keyset page size for the contained-set read.
pub const DEFAULT_PAGE_SIZE: i64 = 5_000;

/// Errors that abort an export run. Only failures *before* the commit
/// rename are here; a prune failure after it is reported in
/// [`ExportReport::prune_errors`] because the day's artifact is already
/// published.
#[derive(Debug, Error)]
pub enum ExportError {
    /// Filesystem failure (create, sync, rename).
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// CSV encoding failure.
    #[error("csv: {0}")]
    Csv(#[from] csv::Error),

    /// Database failure on the contained-set read.
    #[error("database: {0}")]
    Db(#[from] db::DbError),
}

/// Attach the offending path to an io error without losing its kind, so a
/// bare `Permission denied` says which file it means.
fn io_at(path: &Path, err: std::io::Error) -> std::io::Error {
    std::io::Error::new(err.kind(), format!("{err} ({})", path.display()))
}

/// Settings for one export run.
#[derive(Debug, Clone)]
pub struct ExportConfig {
    /// Directory the dated CSV is written into (created if absent).
    pub out_dir: PathBuf,

    /// Days of dated files to keep (including the newest); older ones are
    /// pruned once the run has published its own file.
    pub keep_days: u64,

    /// Keyset page size for the contained-set read (clamped to at least 1).
    pub page_size: i64,

    /// Count only: create nothing, write nothing, prune nothing.
    pub dry_run: bool,

    /// Replace today's file if it is already committed. Without it the run
    /// stops and reports [`ExportReport::already_present`], because the
    /// app serves these URLs `immutable` and rewriting one behind a
    /// cache's back is worse than skipping the run.
    pub force: bool,
}

/// What a retention prune did: what it removed, and what it could not.
#[derive(Debug, Clone, Default)]
pub struct PruneOutcome {
    /// Names removed (or, in dry-run, names that would be removed).
    pub removed: Vec<String>,

    /// Per-file removal failures, each naming the file. A stuck old file is
    /// housekeeping, not a failed export, so it is reported rather than
    /// propagated.
    pub errors: Vec<String>,
}

/// The publication manifest written beside each daily CSV.
///
/// The Geofeeds app reads this to decide which day is published and how
/// to label its download link — the CSV alone is not enough because the
/// row count cannot be recovered without reading the whole file. Field
/// names are a contract with that reader: it ignores unknown fields, so
/// the format can grow without breaking it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportManifest {
    /// The CSV this manifest describes (`geofeed-YYYY-MM-DD.csv`).
    pub file: String,

    /// The export day as [`DATE_FORMAT`].
    pub day: String,

    /// Distinct contained prefixes in the file.
    pub rows: u64,

    /// Bytes in the file; `None` when the size could not be read after the
    /// commit, rather than a zero that would be a lie.
    pub bytes: Option<u64>,

    /// When the export ran, RFC 3339.
    pub generated_at: String,
}

/// The outcome of one export run.
#[derive(Debug, Clone, Default)]
pub struct ExportReport {
    /// The committed (or, in dry-run, would-be) filename. Empty when the
    /// contained set was empty and nothing was written.
    pub filename: String,

    /// Distinct contained prefixes written (counted even in dry-run).
    pub rows: u64,

    /// Bytes in the committed file (`0` in dry-run, or if the post-commit
    /// size read failed — the file itself is committed either way).
    pub bytes: u64,

    /// Names of files removed by the retention prune (would-be names in
    /// dry-run), sorted by name.
    pub pruned: Vec<String>,

    /// Prune failures that did not abort the run.
    pub prune_errors: Vec<String>,

    /// `true` when the contained set was empty and no file was written.
    pub skipped_empty: bool,

    /// `true` when today's file was already committed and the run did
    /// nothing (no contained-set read, no write).
    pub already_present: bool,

    /// The day's manifest could not be written. The CSV is still committed,
    /// so this does not fail the run — but under the manifest-is-publication
    /// rule the day stays invisible to the app's download link until a
    /// `--force` rerun repairs it.
    pub sidecar_error: Option<String>,
}

/// The committed filename for `day`: `geofeed-YYYY-MM-DD.csv`.
#[must_use]
pub fn export_filename(day: NaiveDate) -> String {
    format!("{EXPORT_BASE}-{}{EXPORT_SUFFIX}", day.format(DATE_FORMAT))
}

/// The manifest filename for `day`: `geofeed-YYYY-MM-DD.meta.json`.
#[must_use]
pub fn sidecar_filename(day: NaiveDate) -> String {
    format!("{EXPORT_BASE}-{}{SIDECAR_SUFFIX}", day.format(DATE_FORMAT))
}

/// Validate and parse the `YYYY-MM-DD` between `geofeed-` and a suffix:
/// fixed-width digits, dashes in place, and a real calendar date.
///
/// The width check is not redundant with the parse — chrono's `%Y-%m-%d`
/// accepts unpadded dates like `2026-1-2`, so without it a prune would
/// treat an unpadded look-alike as one of ours and delete it, even though
/// the app's validator would never link it. Both sides demand the same
/// fixed shape.
fn dated_stem(stem: &str) -> Option<NaiveDate> {
    let fixed_shape = stem.len() == 10
        && stem.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !fixed_shape {
        return None;
    }
    NaiveDate::parse_from_str(stem, DATE_FORMAT).ok()
}

/// Parse the date out of an export filename; `None` for any foreign name.
#[must_use]
pub fn parse_export_date(name: &str) -> Option<NaiveDate> {
    let stem = name
        .strip_prefix(&format!("{EXPORT_BASE}-"))?
        .strip_suffix(EXPORT_SUFFIX)?;
    dated_stem(stem)
}

/// Parse the date out of a manifest filename; `None` for any foreign name
/// (the daily CSV included — the two suffixes never overlap).
#[must_use]
pub fn parse_sidecar_date(name: &str) -> Option<NaiveDate> {
    let stem = name
        .strip_prefix(&format!("{EXPORT_BASE}-"))?
        .strip_suffix(SIDECAR_SUFFIX)?;
    dated_stem(stem)
}

/// Whether `name` is one of our own dated artifacts older than the
/// retention window ending at `today` (the window keeps `keep_days` daily
/// files including today's). Foreign names are never expired — only our
/// own dated artifacts are eligible for removal.
///
/// Both halves of a day's pair age together: the CSV and its manifest. A
/// manifest whose CSV was deleted by hand is still ours, so it cannot
/// linger past the window either.
#[must_use]
pub fn is_expired(name: &str, today: NaiveDate, keep_days: u64) -> bool {
    let Some(day) = parse_export_date(name).or_else(|| parse_sidecar_date(name)) else {
        return false;
    };
    // A zero-day window would delete the newest file too; clamp to 1. The
    // window is applied with checked date arithmetic so an absurd
    // `keep_days` cannot wrap into a cutoff *after* today (which would
    // delete the newest file) — an unrepresentable window means nothing is
    // expired, the safe direction.
    let Some(cutoff) = today.checked_sub_days(Days::new(keep_days.max(1) - 1)) else {
        return false;
    };
    day < cutoff
}

/// Names of the expired export files in `dir` (sorted), without deleting.
/// A directory that does not exist has nothing expired in it.
pub fn expired_export_names(
    dir: &Path,
    today: NaiveDate,
    keep_days: u64,
) -> Result<Vec<String>, std::io::Error> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(io_at(dir, err)),
    };

    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| io_at(dir, err))?;
        if !entry.file_type().map_err(|err| io_at(dir, err))?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_expired(&name, today, keep_days) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Delete the expired export files from `dir`.
///
/// A directory that cannot be listed is an error; an individual file that
/// cannot be removed is not — it lands in [`PruneOutcome::errors`] so the
/// caller still finishes with the artifact it already committed.
pub fn prune_old_exports(
    dir: &Path,
    today: NaiveDate,
    keep_days: u64,
) -> Result<PruneOutcome, std::io::Error> {
    let mut outcome = PruneOutcome::default();
    for name in expired_export_names(dir, today, keep_days)? {
        let path = dir.join(&name);
        match fs::remove_file(&path) {
            Ok(()) => outcome.removed.push(name),
            Err(err) => outcome.errors.push(format!("{}: {err}", path.display())),
        }
    }
    Ok(outcome)
}

/// Removes the run's `.part` temp file when dropped, unless the commit
/// rename disarmed it. Without this, every failure path between create and
/// rename leaves a `geofeed-<date>.csv.part-<pid>` behind that no prune
/// ever matches (its name does not end in `.csv`).
struct TempGuard(Option<PathBuf>);

impl TempGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    /// Stop watching the temp file — it has been renamed into place.
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Write one contained row as an RFC 8805 CSV record: the prefix plus the
/// four optional geo fields, absent ones written empty. No header row is
/// ever written — a header would break strict geofeed parsers.
fn write_row<W: std::io::Write>(
    wtr: &mut csv::Writer<W>,
    row: &ContainedEntryRow,
) -> Result<(), ExportError> {
    wtr.write_record([
        &row.prefix.to_string(),
        row.alpha2code.as_deref().unwrap_or(""),
        row.region.as_deref().unwrap_or(""),
        row.city.as_deref().unwrap_or(""),
        row.postal_code.as_deref().unwrap_or(""),
    ])?;
    Ok(())
}

/// The staged temp filename for `name` (per-process, so concurrent runs
/// never collide). A bare filename on purpose: the caller joins it onto the
/// export dir exactly once.
fn temp_name(name: &str) -> String {
    format!("{name}.part-{}", std::process::id())
}

/// Write the day's manifest beside its CSV, atomically: a `.part-<pid>`
/// temp file, `fsync`, then rename. A reader therefore sees either no
/// manifest or a complete one, never a half-written JSON document.
///
/// `bytes` is `None` when the committed file's size could not be read — a
/// publication record records that honestly rather than persisting a
/// known-wrong zero.
fn write_sidecar(
    dir: &Path,
    day: NaiveDate,
    csv_name: &str,
    rows: u64,
    bytes: Option<u64>,
    now: DateTime<Utc>,
) -> Result<(), std::io::Error> {
    let name = sidecar_filename(day);
    let path = dir.join(&name);
    let tmp_path = dir.join(temp_name(&name));
    let manifest = ExportManifest {
        file: csv_name.to_string(),
        day: day.format(DATE_FORMAT).to_string(),
        rows,
        bytes,
        generated_at: now.to_rfc3339(),
    };
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    let mut guard = TempGuard::new(tmp_path.clone());
    let mut file = File::create(&tmp_path).map_err(|err| io_at(&tmp_path, err))?;
    file.write_all(&json).map_err(|err| io_at(&tmp_path, err))?;
    file.sync_all().map_err(|err| io_at(&tmp_path, err))?;
    // Annotated with the destination, not the temp file: the realistic
    // failure (EISDIR / ENOTEMPTY) is about what already sits at `path`.
    fs::rename(&tmp_path, &path).map_err(|err| io_at(&path, err))?;
    guard.disarm();
    Ok(())
}

/// Export every distinct contained prefix to `out_dir/geofeed-<day>.csv`
/// (`day` taken from `now`), then prune files older than the retention
/// window.
///
/// The CSV streams through a `.part-<pid>` temp file; `flush` + `fsync`
/// happen before the rename, so the rename is the atomic commit point and a
/// concurrent reader either sees the old file or the complete new one.
/// An empty contained set writes nothing (`skipped_empty`) — an empty file
/// is not a valid RFC 8805 geofeed — and in that case the prune is
/// skipped too, leaving the last known-good files in place.
pub async fn run_export(
    db: &Db,
    config: &ExportConfig,
    now: DateTime<Utc>,
) -> Result<ExportReport, ExportError> {
    let day = now.date_naive();
    let final_name = export_filename(day);
    let final_path = config.out_dir.join(&final_name);
    let mut report = ExportReport {
        filename: final_name.clone(),
        ..Default::default()
    };

    // A committed day stays committed unless the operator says otherwise:
    // the app serves these URLs `immutable`, so short-circuit before
    // spending the contained-set read.
    if !config.force && final_path.try_exists().unwrap_or(false) {
        report.already_present = true;
        // Keep a broken publication loud on every run, not just the one
        // that broke it: without this the daily cron reports a healthy
        // "already present" forever while the day stays unlinked.
        if !config
            .out_dir
            .join(sidecar_filename(day))
            .try_exists()
            .unwrap_or(false)
        {
            report.sidecar_error = Some(
                "manifest missing for a committed day — run with --force to repair".to_string(),
            );
        }
        retain(config, day, &mut report);
        return Ok(report);
    }

    let tmp_path = config.out_dir.join(temp_name(&final_name));

    // A dry run creates nothing at all — not even the export directory.
    if !config.dry_run {
        fs::create_dir_all(&config.out_dir).map_err(|err| io_at(&config.out_dir, err))?;
    }

    let mut guard = TempGuard::new(tmp_path.clone());
    let mut writer = if config.dry_run {
        None
    } else {
        let file = File::create(&tmp_path).map_err(|err| io_at(&tmp_path, err))?;
        Some(csv::Writer::from_writer(file))
    };

    // A zero page size would make `LIMIT 0` return an empty page that is
    // never shorter than the limit — an endless loop of identical queries.
    let page_size = config.page_size.max(1);
    let mut after: Option<IpNet> = None;
    loop {
        let page = geofeed::list_contained(db, after, page_size).await?;
        let len = page.len();
        if let Some(wtr) = writer.as_mut() {
            for row in &page {
                write_row(wtr, row)?;
            }
        }
        report.rows += len as u64;
        if (len as i64) < page_size {
            break;
        }
        after = page.last().map(|row| row.prefix);
    }

    if report.rows == 0 {
        report.skipped_empty = true;
        report.filename.clear();
        drop(writer);
    } else if let Some(mut wtr) = writer {
        wtr.flush()?;
        let file = wtr
            .into_inner()
            .map_err(|err| ExportError::Io(io_at(&tmp_path, err.into_error())))?;
        file.sync_all().map_err(|err| io_at(&tmp_path, err))?;
        fs::rename(&tmp_path, &final_path).map_err(|err| io_at(&tmp_path, err))?;
        guard.disarm();
        // Past the commit point: a failed size read must not un-publish the
        // file, so the report says 0 bytes and the manifest records the
        // size as unknown rather than persisting a false zero.
        let size = fs::metadata(&final_path).ok().map(|m| m.len());
        report.bytes = size.unwrap_or(0);

        // Publish the manifest. The CSV is already committed, so a
        // manifest failure is reported rather than fatal — but because the
        // manifest *is* the publication record, it does leave the day
        // unlinked by the app until a `--force` rerun repairs it.
        if let Err(err) = write_sidecar(&config.out_dir, day, &final_name, report.rows, size, now) {
            report.sidecar_error = Some(format!("write manifest: {err}"));
        }
    }

    retain(config, day, &mut report);
    Ok(report)
}

/// Apply the retention window after the run has decided what it published.
///
/// Never fails: a prune that cannot finish is reported in the run's
/// `prune_errors` rather than turning a committed export into a failure.
/// A run that published nothing (`skipped_empty`) does not prune at all,
/// so a data outage cannot age the last known-good files out of existence.
fn retain(config: &ExportConfig, day: NaiveDate, report: &mut ExportReport) {
    if report.skipped_empty {
        return;
    }
    if config.dry_run {
        match expired_export_names(&config.out_dir, day, config.keep_days) {
            Ok(names) => report.pruned = names,
            Err(err) => report.prune_errors.push(format!("list exports: {err}")),
        }
        return;
    }
    match prune_old_exports(&config.out_dir, day, config.keep_days) {
        Ok(outcome) => {
            report.pruned = outcome.removed;
            report.prune_errors = outcome.errors;
        }
        Err(err) => report.prune_errors.push(format!("list exports: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).expect("valid date")
    }

    #[test]
    fn export_filename_uses_iso_date() {
        // GIVEN a calendar day
        // WHEN the export filename is built
        let name = export_filename(date(2026, 12, 14));
        // THEN it is the dated artifact name
        assert_eq!(name, "geofeed-2026-12-14.csv");
    }

    #[test]
    fn parse_export_date_round_trips() {
        // GIVEN a filename built by export_filename
        let name = export_filename(date(2026, 1, 2));
        // WHEN the date is parsed back
        // THEN it round-trips
        assert_eq!(parse_export_date(&name), Some(date(2026, 1, 2)));
    }

    #[test]
    fn parse_export_date_rejects_foreign_names() {
        // GIVEN names that are not our dated artifacts
        for name in [
            "readme.txt",
            "geofeed.csv",
            "geofeed-2026-12-14.txt",
            "other-2026-12-14.csv",
            "geofeed-2026-12.csv",
            "geofeed-2026-13-01.csv",
            "geofeed-.csv",
            "",
        ] {
            // WHEN parsed
            // THEN none decode to a date
            assert_eq!(parse_export_date(name), None, "{name} must not parse");
        }
    }

    #[test]
    fn sidecar_filename_pairs_the_daily_csv() {
        // GIVEN a calendar day
        let day = date(2026, 12, 14);
        // WHEN the manifest name is built
        // THEN it is the CSV's name with the manifest suffix, and is not
        // itself a valid CSV name (so the app can never serve it)
        assert_eq!(sidecar_filename(day), "geofeed-2026-12-14.meta.json");
        assert_eq!(parse_export_date(&sidecar_filename(day)), None);
    }

    #[test]
    fn parse_sidecar_date_round_trips_and_rejects_the_csv() {
        // GIVEN a manifest name built by sidecar_filename
        let name = sidecar_filename(date(2026, 1, 2));
        // WHEN parsed
        // THEN it round-trips
        assert_eq!(parse_sidecar_date(&name), Some(date(2026, 1, 2)));

        // AND the daily CSV and foreign names do not decode
        for foreign in [
            "geofeed-2026-12-14.csv",
            "readme.meta.json",
            "geofeed-2026-12.meta.json",
            "geofeed-2026-13-01.meta.json",
            "geofeed-2026-12-14.json",
            "",
        ] {
            assert_eq!(
                parse_sidecar_date(foreign),
                None,
                "{foreign} must not parse"
            );
        }
    }

    #[test]
    fn unpadded_lookalikes_are_not_ours_to_delete() {
        // GIVEN names chrono's `%Y-%m-%d` would happily parse but that are
        // not our fixed-width artifacts — the app would never link them, so
        // a prune must not claim them either
        for name in [
            "geofeed-2026-1-2.csv",
            "geofeed-2026-1-2.meta.json",
            "geofeed-26-12-02.csv",
            "geofeed-2026-12-2.csv",
        ] {
            // WHEN inspected by every name parser
            // THEN none of them claims the name
            assert_eq!(parse_export_date(name), None, "{name} must not parse");
            assert_eq!(parse_sidecar_date(name), None, "{name} must not parse");
            assert!(
                !is_expired(name, date(2026, 12, 14), 1),
                "{name} must survive a prune"
            );
        }
    }

    #[test]
    fn is_expired_ages_the_manifest_with_its_csv() {
        let today = date(2026, 12, 14);
        // GIVEN both halves of a day inside and outside the window
        // THEN they age identically
        assert!(!is_expired("geofeed-2026-12-14.meta.json", today, 7));
        assert!(!is_expired("geofeed-2026-12-08.meta.json", today, 7));
        assert!(is_expired("geofeed-2026-12-07.meta.json", today, 7));
        assert!(is_expired("geofeed-2025-12-14.meta.json", today, 7));

        // AND a foreign manifest-shaped name is never ours to delete
        assert!(!is_expired("other-2020-01-01.meta.json", today, 1));
    }

    #[test]
    fn write_sidecar_writes_a_readable_manifest() {
        // GIVEN an export dir and a committed day
        let dir = scratch_dir("sidecar");
        // WHEN the manifest is written
        write_sidecar(
            &dir,
            date(2026, 12, 14),
            "geofeed-2026-12-14.csv",
            5757,
            Some(207_341),
            DateTime::parse_from_rfc3339("2026-12-14T06:00:03Z")
                .expect("ts")
                .with_timezone(&Utc),
        )
        .expect("write sidecar");
        // THEN it parses back into the exact manifest, with no temp file left
        let text = fs::read_to_string(dir.join("geofeed-2026-12-14.meta.json")).expect("read");
        let manifest: ExportManifest = serde_json::from_str(&text).expect("parse manifest");
        assert_eq!(
            manifest,
            ExportManifest {
                file: "geofeed-2026-12-14.csv".to_string(),
                day: "2026-12-14".to_string(),
                rows: 5757,
                bytes: Some(207_341),
                generated_at: "2026-12-14T06:00:03+00:00".to_string(),
            }
        );
        assert_eq!(
            parse_export_date(&manifest.file),
            Some(date(2026, 12, 14)),
            "the manifest must name a valid export file"
        );
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".part-"))
            .collect();
        assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn write_sidecar_honours_a_relative_export_dir() {
        // GIVEN a *relative* export dir — the shape a justfile passes, and
        // exactly what the original double-join bug broke on. Cargo runs
        // tests from the package root, so this path stays relative.
        let dir = Path::new("target/geofeed-export-relative-sidecar");
        fs::create_dir_all(dir).expect("mkdir");

        // WHEN the manifest is written through the real function
        write_sidecar(
            dir,
            date(2026, 12, 14),
            "geofeed-2026-12-14.csv",
            7,
            Some(42),
            DateTime::parse_from_rfc3339("2026-12-14T06:00:00Z")
                .expect("ts")
                .with_timezone(&Utc),
        )
        .expect("a relative export dir must work");

        // THEN the manifest sits directly inside it, not nested under a
        // second copy of the dir's own path
        assert!(dir.join("geofeed-2026-12-14.meta.json").is_file());
        assert!(
            !Path::new("target/geofeed-export-relative-sidecar/target").exists(),
            "the export dir was nested into itself"
        );

        // AND no temp file leaked
        let leftovers: Vec<String> = fs::read_dir(dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".part-"))
            .collect();
        assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn is_expired_keeps_the_window_and_prunes_older() {
        let today = date(2026, 12, 14);
        // GIVEN files inside and outside a 7-day window ending today
        // THEN the newest 7 days (incl. today) are kept
        assert!(!is_expired("geofeed-2026-12-14.csv", today, 7));
        assert!(!is_expired("geofeed-2026-12-08.csv", today, 7));
        // AND anything older is expired
        assert!(is_expired("geofeed-2026-12-07.csv", today, 7));
        assert!(is_expired("geofeed-2025-12-14.csv", today, 7));
    }

    #[test]
    fn is_expired_never_touches_foreign_names() {
        // GIVEN a foreign file of any age
        // THEN it is never expired
        assert!(!is_expired(
            "nro-20200101T000000Z.txt",
            date(2026, 12, 14),
            1
        ));
    }

    #[test]
    fn keep_days_one_keeps_only_today() {
        let today = date(2026, 12, 14);
        // GIVEN a one-day window
        // THEN only today's file survives
        assert!(!is_expired("geofeed-2026-12-14.csv", today, 1));
        assert!(is_expired("geofeed-2026-12-13.csv", today, 1));
    }

    #[test]
    fn keep_days_zero_clamps_to_one() {
        let today = date(2026, 12, 14);
        // GIVEN a degenerate zero-day window
        // THEN it behaves like one day (never deletes the newest file)
        assert!(!is_expired("geofeed-2026-12-14.csv", today, 0));
        assert!(is_expired("geofeed-2026-12-13.csv", today, 0));
    }

    #[test]
    fn absurd_keep_days_expires_nothing() {
        let today = date(2026, 12, 14);
        // GIVEN retention values that would wrap a naive integer cast:
        // `as i64` turns 2^63 negative (overflow panic) and u64::MAX into
        // -1, whose cutoff lands *after* today and deletes the newest file
        // THEN none of them expire anything
        for keep in [1u64 << 62, 1 << 63, u64::MAX] {
            assert!(
                !is_expired("geofeed-2026-12-13.csv", today, keep),
                "{keep} expired yesterday's file"
            );
            assert!(
                !is_expired("geofeed-1900-01-01.csv", today, keep),
                "{keep} expired an ancient file"
            );
        }
        // AND a large-but-sane window still works normally
        assert!(!is_expired("geofeed-2026-12-13.csv", today, 3650));
        assert!(is_expired("geofeed-2010-12-13.csv", today, 3650));
    }

    /// A uniquely-named scratch dir for the prune tests.
    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "geofeed-export-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    #[test]
    fn prune_removes_expired_and_keeps_the_rest() {
        // GIVEN a dir with old exports, fresh exports, and a foreign file
        let dir = scratch_dir("prune");
        let today = date(2026, 12, 14);
        for name in [
            "geofeed-2026-12-01.csv",
            "geofeed-2026-12-14.csv",
            "notes.txt",
        ] {
            fs::write(dir.join(name), "x").expect("write");
        }
        // WHEN pruning with a 7-day window
        let outcome = prune_old_exports(&dir, today, 7).expect("prune");
        // THEN only the expired export is removed, foreign files untouched
        assert_eq!(outcome.removed, vec!["geofeed-2026-12-01.csv".to_string()]);
        assert!(outcome.errors.is_empty());
        assert!(dir.join("geofeed-2026-12-14.csv").exists());
        assert!(dir.join("notes.txt").exists());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn prune_removes_an_expired_manifest_even_without_its_csv() {
        // GIVEN an expired manifest whose CSV is already gone, an expired
        // pair, and a manifest inside the window
        let dir = scratch_dir("prune-sidecar");
        let today = date(2026, 12, 14);
        for name in [
            "geofeed-2026-12-01.csv",
            "geofeed-2026-12-01.meta.json",
            "geofeed-2026-11-30.meta.json",
            "geofeed-2026-12-14.csv",
            "geofeed-2026-12-14.meta.json",
        ] {
            fs::write(dir.join(name), "{}").expect("write");
        }
        // WHEN pruning with a 7-day window
        let outcome = prune_old_exports(&dir, today, 7).expect("prune");
        // THEN every expired artifact of ours goes, and today's pair stays
        assert_eq!(
            outcome.removed,
            vec![
                "geofeed-2026-11-30.meta.json".to_string(),
                "geofeed-2026-12-01.csv".to_string(),
                "geofeed-2026-12-01.meta.json".to_string(),
            ]
        );
        assert!(outcome.errors.is_empty());
        assert!(dir.join("geofeed-2026-12-14.csv").exists());
        assert!(dir.join("geofeed-2026-12-14.meta.json").exists());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn expired_names_lists_without_deleting() {
        // GIVEN a dir with one expired export
        let dir = scratch_dir("list");
        fs::write(dir.join("geofeed-2026-11-01.csv"), "x").expect("write");
        // WHEN listing expired names
        let names = expired_export_names(&dir, date(2026, 12, 14), 7).expect("list");
        // THEN the name is reported and the file remains
        assert_eq!(names, vec!["geofeed-2026-11-01.csv".to_string()]);
        assert!(dir.join("geofeed-2026-11-01.csv").exists());
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn expired_names_treats_a_missing_dir_as_empty() {
        // GIVEN a directory that was never created
        let dir = std::env::temp_dir().join(format!(
            "geofeed-export-test-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        // WHEN listing expired names
        let names =
            expired_export_names(&dir, date(2026, 12, 14), 7).expect("missing dir is empty");
        // THEN it is an empty list, not an error
        assert!(names.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn prune_reports_a_file_it_cannot_remove() {
        use std::os::unix::fs::PermissionsExt;

        // GIVEN an expired export in a directory that forbids writes
        let dir = scratch_dir("prune-denied");
        fs::write(dir.join("geofeed-2026-12-01.csv"), "x").expect("write");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).expect("chmod");

        // WHEN pruning
        let outcome = prune_old_exports(&dir, date(2026, 12, 14), 7).expect("list succeeds");

        // THEN exactly the one expired file was attempted — never more,
        // whatever else is in the directory
        assert_eq!(
            outcome.removed.len() + outcome.errors.len(),
            1,
            "exactly one expired file must be attempted: {outcome:?}"
        );

        // AND a blocked removal is reported, not thrown. Root bypasses the
        // permission bits (CAP_DAC_OVERRIDE) and unlinks anyway — CI runs
        // as root — so the blocked branch only asserts where the chmod can
        // actually bite.
        if !outcome.errors.is_empty() {
            assert!(outcome.removed.is_empty(), "{outcome:?}");
            assert_eq!(outcome.errors.len(), 1, "{outcome:?}");
            assert!(outcome.errors[0].contains("geofeed-2026-12-01.csv"));
        }

        // AND the dir is removable again afterwards
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("restore perms");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn temp_guard_removes_unless_disarmed() {
        // GIVEN a temp file under guard
        let dir = scratch_dir("guard");
        let kept = dir.join("committed.part-1");
        let removed = dir.join("abandoned.part-1");
        fs::write(&kept, "x").expect("write kept");
        fs::write(&removed, "x").expect("write removed");

        // WHEN one guard is disarmed (the commit path) and one is not
        let mut armed = TempGuard::new(kept.clone());
        armed.disarm();
        drop(armed);
        drop(TempGuard::new(removed.clone()));

        // THEN the committed file survives and the abandoned one is gone
        assert!(kept.exists(), "disarmed guard must not delete");
        assert!(!removed.exists(), "dropped guard must delete the temp file");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn write_row_emits_rfc8805_shape_with_empty_optionals() {
        // GIVEN a row with only the prefix and a country
        let row = ContainedEntryRow {
            registry: db::results::Registry::Arin,
            prefix: "192.0.2.0/24".parse().unwrap(),
            alpha2code: Some("US".into()),
            region: None,
            city: None,
            postal_code: None,
            line_number: 1,
            rdap_result_address: "192.0.2.1".parse().unwrap(),
        };
        let mut wtr = csv::Writer::from_writer(Vec::new());
        // WHEN the row is written
        write_row(&mut wtr, &row).expect("write row");
        let bytes = wtr.into_inner().expect("into_inner");
        // THEN it is a five-field RFC 8805 record with empty optionals
        assert_eq!(
            String::from_utf8(bytes).expect("utf8"),
            "192.0.2.0/24,US,,,\n"
        );
    }
}
