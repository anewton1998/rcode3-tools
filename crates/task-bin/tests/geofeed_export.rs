//! Integration tests for the daily contained-set CSV export
//! (`task_bin::geofeed_export`) against a real Postgres via `db::testutil`.
//! Run with `cargo test -p task-bin --features db/testutil` (Docker).
//!
//! The pure filename/retention logic is unit-tested in the module itself;
//! what is exercised here is the paginated contained-set read, the atomic
//! commit, the RFC 8805 output shape, and the prune against real files.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use chrono::{NaiveDate, Utc};
use db::geofeed::{self, GeofeedClaim, NewGeofeedEntry};
use db::results::{self, Registry};
use task_bin::geofeed_export::{self, ExportConfig, ExportError};

/// A fixed "now" for deterministic filenames: 2026-12-14 06:00 UTC.
fn now() -> chrono::DateTime<Utc> {
    NaiveDate::from_ymd_opt(2026, 12, 14)
        .expect("date")
        .and_hms_opt(6, 0, 0)
        .expect("time")
        .and_utc()
}

/// A uniquely-named scratch export dir.
fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "geofeed-export-it-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// Store a minimal RDAP result row (the FK parent for entries).
async fn store_result(db: &db::Db, addr: &str) {
    let address: IpAddr = addr.parse().expect("addr");
    results::upsert_rdap_result(
        db,
        address,
        Registry::Arin,
        None,
        None,
        "{}",
        None,
        None,
        None,
        None,
    )
    .await
    .expect("upsert result");
}

/// Attach geofeed entries to the result for `addr`.
async fn attach(db: &db::Db, addr: &str, entries: &[(&str, GeofeedClaim)]) {
    let address: IpAddr = addr.parse().expect("addr");
    let new: Vec<NewGeofeedEntry> = entries
        .iter()
        .enumerate()
        .map(|(i, (prefix, claim))| NewGeofeedEntry {
            prefix: prefix.parse().expect("prefix"),
            claim: *claim,
            sig_claim: GeofeedClaim::NotApplicable,
            alpha2code: Some("US".into()),
            region: Some("US-CA".into()),
            city: Some("Mountain View".into()),
            postal_code: None,
            line_number: i as i64 + 1,
            repaired: false,
        })
        .collect();
    let mut tx = db.pool().begin().await.expect("begin");
    geofeed::replace_entries(&mut tx, address, &new)
        .await
        .expect("replace entries");
    tx.commit().await.expect("commit");
}

/// Read the committed export file's lines (trailing newline dropped).
fn export_lines(dir: &Path, name: &str) -> Vec<String> {
    let text = std::fs::read_to_string(dir.join(name)).expect("read export");
    text.lines().map(str::to_string).collect()
}

fn config(out_dir: PathBuf) -> ExportConfig {
    ExportConfig {
        out_dir,
        keep_days: 7,
        page_size: 100,
        dry_run: false,
        force: false,
    }
}

#[tokio::test]
async fn export_writes_only_contained_distinct_prefixes() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    store_result(&ctx.db, "198.51.100.2").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[
            ("192.0.2.0/24", GeofeedClaim::Contained),
            ("192.0.2.128/25", GeofeedClaim::Contained),
            ("192.0.3.0/24", GeofeedClaim::Overclaimed),
            ("192.0.4.0/23", GeofeedClaim::PartiallyOverclaimed),
        ],
    )
    .await;
    // The same contained prefix from another result must collapse to one row.
    attach(
        &ctx.db,
        "198.51.100.2",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    let dir = scratch_dir("content");
    let report = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("export");

    assert_eq!(report.rows, 2, "distinct contained prefixes only");
    assert_eq!(report.filename, "geofeed-2026-12-14.csv");
    assert!(!report.skipped_empty);
    assert!(report.bytes > 0);
    // THEN the file is RFC 8805: prefix + four geo fields, no header.
    assert_eq!(
        export_lines(&dir, "geofeed-2026-12-14.csv"),
        vec![
            "192.0.2.0/24,US,US-CA,Mountain View,".to_string(),
            "192.0.2.128/25,US,US-CA,Mountain View,".to_string(),
        ]
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn export_dry_run_counts_without_writing() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    let dir = scratch_dir("dry");
    let mut cfg = config(dir.clone());
    cfg.dry_run = true;
    let report = geofeed_export::run_export(&ctx.db, &cfg, now())
        .await
        .expect("dry export");

    // THEN rows are counted but nothing is written.
    assert_eq!(report.rows, 1);
    assert_eq!(report.bytes, 0);
    assert!(
        !dir.join("geofeed-2026-12-14.csv").exists(),
        "dry run must not write the export"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn export_empty_set_writes_no_file() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.3.0/24", GeofeedClaim::Overclaimed)],
    )
    .await;

    let dir = scratch_dir("empty");
    let report = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("export");

    // THEN the run succeeds but publishes nothing.
    assert_eq!(report.rows, 0);
    assert!(report.skipped_empty);
    assert_eq!(report.filename, "");
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .collect();
    assert!(leftovers.is_empty(), "no file or temp left behind");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn export_prunes_old_files_and_keeps_foreign_ones() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    let dir = scratch_dir("prune");
    std::fs::write(dir.join("geofeed-2026-12-01.csv"), "old").expect("write old");
    std::fs::write(dir.join("geofeed-2026-12-10.csv"), "recent").expect("write recent");
    std::fs::write(dir.join("notes.txt"), "foreign").expect("write foreign");

    let report = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("export");

    // THEN only the out-of-window export is pruned.
    assert_eq!(report.pruned, vec!["geofeed-2026-12-01.csv".to_string()]);
    assert!(!dir.join("geofeed-2026-12-01.csv").exists());
    assert!(dir.join("geofeed-2026-12-10.csv").exists());
    assert!(dir.join("geofeed-2026-12-14.csv").exists());
    assert!(dir.join("notes.txt").exists());
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn export_paginates_with_a_small_page_size() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[
            ("192.0.2.0/24", GeofeedClaim::Contained),
            ("192.0.3.0/24", GeofeedClaim::Contained),
            ("192.0.4.0/24", GeofeedClaim::Contained),
        ],
    )
    .await;

    let dir = scratch_dir("pages");
    let mut cfg = config(dir.clone());
    cfg.page_size = 1;
    let report = geofeed_export::run_export(&ctx.db, &cfg, now())
        .await
        .expect("export");

    // THEN every page was followed and all rows landed in one file.
    assert_eq!(report.rows, 3);
    assert_eq!(export_lines(&dir, "geofeed-2026-12-14.csv").len(), 3);
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn export_reports_io_error_for_unwritable_dir() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    // GIVEN an out dir that is actually a file — create_dir_all must fail.
    let blocker = scratch_dir("blocked-file");
    let file_path = blocker.join("not-a-dir");
    std::fs::write(&file_path, "x").expect("write blocker");

    let cfg = config(file_path.clone());
    let result: Result<_, ExportError> = geofeed_export::run_export(&ctx.db, &cfg, now()).await;

    // THEN the failure surfaces as an io error, not a panic.
    assert!(matches!(result, Err(ExportError::Io(_))));
    std::fs::remove_dir_all(&blocker).expect("cleanup");
}

#[tokio::test]
async fn export_refuses_to_replace_a_committed_day_without_force() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    let dir = scratch_dir("already");
    let first = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("first export");
    assert!(!first.already_present);

    // GIVEN today's file is committed, then marked so a rewrite is visible
    let committed = dir.join("geofeed-2026-12-14.csv");
    std::fs::write(&committed, "SENTINEL").expect("write sentinel");

    // WHEN exporting again without force
    let second = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("second export");

    // THEN the run short-circuits and the committed bytes are untouched
    assert!(second.already_present);
    assert_eq!(second.rows, 0, "the contained set must not even be read");
    assert_eq!(
        std::fs::read_to_string(&committed).expect("read"),
        "SENTINEL"
    );

    // AND with force the day is replaced
    let mut forced = config(dir.clone());
    forced.force = true;
    let third = geofeed_export::run_export(&ctx.db, &forced, now())
        .await
        .expect("forced export");
    assert!(!third.already_present);
    assert_eq!(third.rows, 1);
    assert_eq!(
        export_lines(&dir, "geofeed-2026-12-14.csv"),
        vec!["192.0.2.0/24,US,US-CA,Mountain View,".to_string()]
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn dry_run_creates_no_export_directory() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    // GIVEN an export dir that does not exist yet
    let dir = scratch_dir("dry-absent").join("nested");
    assert!(!dir.exists());

    // WHEN counting in dry-run
    let mut cfg = config(dir.clone());
    cfg.dry_run = true;
    let report = geofeed_export::run_export(&ctx.db, &cfg, now())
        .await
        .expect("dry export");

    // THEN rows are counted and nothing at all was created on disk
    assert_eq!(report.rows, 1);
    assert!(!dir.exists(), "dry run must not create the export dir");
}

#[tokio::test]
async fn skipped_empty_leaves_previous_exports_alone() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.3.0/24", GeofeedClaim::Overclaimed)],
    )
    .await;

    // GIVEN nothing is contained but last week's exports exist
    let dir = scratch_dir("empty-retain");
    std::fs::write(dir.join("geofeed-2026-12-01.csv"), "old").expect("write old");

    // WHEN exporting
    let report = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("export");

    // THEN the prune is skipped: a data outage must not age out the
    // last known-good files
    assert!(report.skipped_empty);
    assert!(report.pruned.is_empty());
    assert!(dir.join("geofeed-2026-12-01.csv").exists());
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn zero_page_size_terminates_instead_of_looping() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[
            ("192.0.2.0/24", GeofeedClaim::Contained),
            ("192.0.3.0/24", GeofeedClaim::Contained),
            ("192.0.4.0/24", GeofeedClaim::Contained),
        ],
    )
    .await;

    // GIVEN a zero page size (a `LIMIT 0` that never ends on its own)
    let dir = scratch_dir("zero-page");
    let mut cfg = config(dir.clone());
    cfg.page_size = 0;

    // WHEN exporting
    let report = geofeed_export::run_export(&ctx.db, &cfg, now())
        .await
        .expect("export");

    // THEN the page size is clamped and every row still lands
    assert_eq!(report.rows, 3);
    assert_eq!(export_lines(&dir, "geofeed-2026-12-14.csv").len(), 3);
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn dry_run_reports_an_already_committed_day_instead_of_counting() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    let dir = scratch_dir("dry-already");
    geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("first export");

    // GIVEN today's file is committed and the contained set has since grown
    store_result(&ctx.db, "198.51.100.2").await;
    attach(
        &ctx.db,
        "198.51.100.2",
        &[("192.0.9.0/24", GeofeedClaim::Contained)],
    )
    .await;

    // WHEN counting in dry-run
    let mut cfg = config(dir.clone());
    cfg.dry_run = true;
    let report = geofeed_export::run_export(&ctx.db, &cfg, now())
        .await
        .expect("dry run");

    // THEN the dry run predicts *this* invocation: it skips, exactly as a
    // real run would, rather than reporting how many rows exist today
    assert!(report.already_present);
    assert_eq!(report.rows, 0);
    assert!(!report.skipped_empty);

    // AND a forced dry run does count the grown set
    let mut forced = cfg.clone();
    forced.force = true;
    let forced = geofeed_export::run_export(&ctx.db, &forced, now())
        .await
        .expect("forced dry run");
    assert!(!forced.already_present);
    assert_eq!(forced.rows, 2);
    assert!(
        dir.join("geofeed-2026-12-14.csv").exists(),
        "a dry run must not write"
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

// --- the publication manifest -----------------------------------------

/// Read the day's manifest from disk and parse it.
fn read_manifest(dir: &Path, day: &str) -> task_bin::geofeed_export::ExportManifest {
    let text = std::fs::read_to_string(dir.join(format!("geofeed-{day}.meta.json")))
        .expect("read manifest");
    serde_json::from_str(&text).expect("parse manifest")
}

#[tokio::test]
async fn export_publishes_a_manifest_that_matches_the_csv() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[
            ("192.0.2.0/24", GeofeedClaim::Contained),
            ("192.0.2.128/25", GeofeedClaim::Contained),
        ],
    )
    .await;

    let dir = scratch_dir("manifest");
    let report = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("export");
    assert_eq!(report.sidecar_error, None);

    // THEN the manifest names the CSV it describes and agrees with it on
    // both row count and size
    let manifest = read_manifest(&dir, "2026-12-14");
    assert_eq!(manifest.file, "geofeed-2026-12-14.csv");
    assert_eq!(manifest.day, "2026-12-14");
    assert_eq!(manifest.rows, 2);
    assert_eq!(manifest.rows, report.rows);
    assert_eq!(manifest.bytes, Some(report.bytes));
    assert_eq!(
        manifest.bytes,
        Some(
            std::fs::metadata(dir.join("geofeed-2026-12-14.csv"))
                .expect("stat csv")
                .len()
        ),
        "the manifest must describe the bytes actually on disk"
    );
    assert_eq!(
        manifest.rows,
        export_lines(&dir, "geofeed-2026-12-14.csv").len() as u64,
        "the manifest must match the CSV's line count"
    );
    assert!(
        manifest.generated_at.starts_with("2026-12-14T06:00:00"),
        "generated_at: {}",
        manifest.generated_at
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn a_blocked_manifest_write_warns_without_losing_the_csv() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    // GIVEN the manifest path is occupied by a directory, so the commit
    // rename onto it fails with EISDIR for any user (root included)
    let dir = scratch_dir("manifest-blocked");
    std::fs::create_dir(dir.join("geofeed-2026-12-14.meta.json")).expect("plant dir");

    // WHEN exporting
    let report = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("a manifest failure must not fail the run");

    // THEN the CSV is committed and the failure is reported, not swallowed
    assert_eq!(report.rows, 1);
    assert!(report.bytes > 0);
    assert!(dir.join("geofeed-2026-12-14.csv").is_file());
    let err = report.sidecar_error.expect("the failure must be reported");
    assert!(err.contains("manifest"), "{err}");
    assert!(err.contains("geofeed-2026-12-14.meta.json"), "{err}");

    // AND no temp file leaked
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".part-"))
        .collect();
    assert!(leftovers.is_empty(), "temp file leaked: {leftovers:?}");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn force_rerun_refreshes_the_manifest() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    let dir = scratch_dir("manifest-force");
    geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("first export");
    assert_eq!(read_manifest(&dir, "2026-12-14").rows, 1);

    // GIVEN the contained set has since grown
    store_result(&ctx.db, "198.51.100.2").await;
    attach(
        &ctx.db,
        "198.51.100.2",
        &[("192.0.9.0/24", GeofeedClaim::Contained)],
    )
    .await;

    // WHEN re-exporting with force
    let mut forced = config(dir.clone());
    forced.force = true;
    let report = geofeed_export::run_export(&ctx.db, &forced, now())
        .await
        .expect("forced export");

    // THEN the manifest is rewritten to match the new file
    assert_eq!(report.rows, 2);
    let manifest = read_manifest(&dir, "2026-12-14");
    assert_eq!(manifest.rows, 2);
    assert_eq!(
        manifest.bytes,
        Some(
            std::fs::metadata(dir.join("geofeed-2026-12-14.csv"))
                .expect("stat csv")
                .len()
        )
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[tokio::test]
async fn nothing_is_published_without_a_committed_csv() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    // GIVEN a dry run
    let dir = scratch_dir("manifest-dry");
    let mut dry = config(dir.clone());
    dry.dry_run = true;
    let report = geofeed_export::run_export(&ctx.db, &dry, now())
        .await
        .expect("dry run");

    // THEN no manifest exists without a committed CSV
    assert_eq!(report.rows, 1);
    assert!(
        !dir.join("geofeed-2026-12-14.meta.json").exists(),
        "a dry run must not publish"
    );

    // AND an empty contained set publishes nothing either
    let empty_ctx = db::testutil::fresh_db().await;
    let empty_dir = scratch_dir("manifest-empty");
    let report = geofeed_export::run_export(&empty_ctx.db, &config(empty_dir.clone()), now())
        .await
        .expect("empty export");
    assert!(report.skipped_empty);
    assert_eq!(report.sidecar_error, None);
    assert!(!empty_dir.join("geofeed-2026-12-14.meta.json").exists());

    std::fs::remove_dir_all(&dir).expect("cleanup");
    std::fs::remove_dir_all(&empty_dir).expect("cleanup");
}

#[tokio::test]
async fn a_committed_day_with_a_missing_manifest_keeps_warning() {
    let ctx = db::testutil::fresh_db().await;
    store_result(&ctx.db, "198.51.100.1").await;
    attach(
        &ctx.db,
        "198.51.100.1",
        &[("192.0.2.0/24", GeofeedClaim::Contained)],
    )
    .await;

    let dir = scratch_dir("missing-manifest");
    let first = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("first export");
    assert_eq!(first.sidecar_error, None);

    // GIVEN the manifest is deleted, leaving a committed but unpublished day
    std::fs::remove_file(dir.join("geofeed-2026-12-14.meta.json")).expect("remove manifest");

    // WHEN the ordinary (unforced) daily run happens again
    let second = geofeed_export::run_export(&ctx.db, &config(dir.clone()), now())
        .await
        .expect("a broken publication must not fail the run");

    // THEN it still refuses to rewrite the committed day, but the failure
    // stays reported instead of going silent after the first run
    assert!(second.already_present);
    assert_eq!(second.rows, 0, "the contained set must not be read");
    let err = second
        .sidecar_error
        .expect("the broken publication must stay reported");
    assert!(err.contains("--force"), "{err}");

    // AND --force repairs it
    let mut forced = config(dir.clone());
    forced.force = true;
    let third = geofeed_export::run_export(&ctx.db, &forced, now())
        .await
        .expect("forced export");
    assert_eq!(third.sidecar_error, None);
    assert!(dir.join("geofeed-2026-12-14.meta.json").is_file());
    std::fs::remove_dir_all(&dir).expect("cleanup");
}
