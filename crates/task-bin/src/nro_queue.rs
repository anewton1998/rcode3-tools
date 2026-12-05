//! Enqueue pipeline for the `nro-enqueue` binary: reads the pipe-delimited NRO
//! extended-stats stream and pushes every per-RIR **IP** delegation entry into
//! the durable Postgres queue (the `db` crate's [`queue`]), one registry-scoped
//! topic at a time. Serial, aggregate-summary and IANA-reserved records are
//! skipped via the pure classifiers in [`crate::nro`], as are AS-number
//! records. This pipeline only queues — the producer `nro-extended-stats`
//! populates the reference tables.
//!
//! Design notes:
//! - **Transactional batches.** Each flush is one `INSERT .. ON CONFLICT DO
//!   NOTHING` transaction per topic, so a mid-batch failure leaves nothing half
//!   inserted.
//! - **Content-addressed dedup.** By default a row's `dedup_key` is the record
//!   line itself (which carries a per-record hash), so a byte-identical
//!   delegation is enqueued once ever; a changed record re-enqueues.
//! - **Refresh mode.** `dedup_salt = Some(salt)` (the NRO serial) prefixes the
//!   key, re-queueing every IP delegation line of the snapshot; the same salt
//!   twice is a no-op. Skipped record kinds (serial / summary / iana / ASN)
//!   never re-queue — they never queue at all.
//! - **AS numbers are never queued.** An `asn`/`autnum` record is not an IP
//!   resource, so the RDAP dequeue worker has nothing to query for it and
//!   discards it on arrival — ~118k rows per snapshot of pure churn. Skipping
//!   them here keeps them out of the queue at the source. Nothing is lost: the
//!   producer already stores every ASN in `nro_asn_allocations`.
//! - **Queue per registry.** Records go to `nro-delegations/<registry>` (see
//!   [`topic_for`]), each drained and rate-limited by its own worker.
//! - **Idle gate.** The caller passes an `allowed` set of idle registries;
//!   records outside it are skipped (`skipped_busy`) so a draining RIR never
//!   gets a second snapshot piled on.
//! - [`run`] orchestrates it all — file resolution, the gate, and
//!   [`enqueue_stats`] — so the binary stays a thin clap wrapper over
//!   [`EnqueueConfig`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use thiserror::Error;

use db::{
    Db, queue,
    results::{Registry, all_registries},
};

use crate::cli::read_first_line;
use crate::nro::{
    NroError, is_asn_line, is_iana_line, is_serial_line, is_summary_line, latest_stats_file,
    serial_of, validate_first_line,
};
use crate::taskrun::{self, WorkerState};

/// The base queue topic this pipeline produces to and the dequeue consumes from.
///
/// The live topics are registry-scoped: `nro-delegations/<registry>` (see
/// [`topic_for`]). This base name is the shared prefix.
pub const NRO_TOPIC: &str = "nro-delegations";

/// The per-registry queue topic for `registry` (`nro-delegations/<registry>`).
pub fn topic_for(registry: &Registry) -> String {
    format!("{NRO_TOPIC}/{registry}")
}

/// The `task_runs` task name of the dequeue worker that serves `registry`
/// (`nro-dequeue/<registry>`).
///
/// `nro-enqueue` reads each registry worker's state under this name to decide
/// whether that RIR's queue has drained before enqueuing to it.
pub fn dequeue_task_for(registry: &Registry) -> String {
    format!("nro-dequeue/{registry}")
}

/// Counts produced by a single enqueue pass over a stats stream.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EnqueueStats {
    /// Delegation rows inserted into the queue.
    pub enqueued: usize,
    /// Rows skipped because their dedup key already existed.
    pub deduped: usize,
    /// NRO serial records skipped.
    pub skipped_serial: usize,
    /// Aggregate summary records skipped.
    pub skipped_summary: usize,
    /// IANA reserved records skipped.
    pub skipped_iana: usize,
    /// AS-number (`asn`/`autnum`) records skipped — never queued, because the
    /// RDAP dequeue worker has no IP to query for them.
    pub skipped_asn: usize,
    /// Delegation records NOT enqueued because their registry's dequeue worker
    /// was not idle (the per-registry idle gate).
    pub skipped_busy: usize,
}

/// Read `reader` line by line and enqueue every IP delegation entry into its
/// per-registry queue topic.
///
/// Blank lines are ignored; the serial / summary / iana / AS-number records are
/// counted as skipped; all other lines are buffered and flushed every
/// `batch_size` entries (plus a final flush for the remainder). Each flush is
/// one transaction that inserts the queue batch, grouped by topic.
///
/// The skips are tested in a fixed order — serial, summary, iana, then ASN — so
/// the counters stay disjoint: `nro|*|asn|*|117676|summary` lands in
/// [`EnqueueStats::skipped_summary`] and `iana|ZZ|asn|…` in
/// [`EnqueueStats::skipped_iana`], leaving [`EnqueueStats::skipped_asn`] for
/// genuine per-RIR AS-number delegations only.
///
/// `allowed` is the per-registry idle gate: a record whose registry is in the set
/// is enqueued under `topic_for(registry)`; a record whose registry is outside it
/// is **not** enqueued (counted as [`EnqueueStats::skipped_busy`]) so a
/// still-draining RIR's queue never grows by a second snapshot. A record whose
/// registry field does not parse to a known RIR is still enqueued (under its raw
/// name) so it is never silently dropped — it simply has no worker to drain it.
///
/// `dedup_salt` scopes the per-row dedup key: `None` content-addresses each
/// row by its line (unchanged records never re-enqueue across snapshots),
/// while `Some(salt)` prefixes the key so a full-refresh run re-queues every
/// IP delegation line of the snapshot.
///
/// # Errors
///
/// Returns [`NroError::Read`] if the stream cannot be read and
/// [`NroError::Queue`] if a batch transaction fails.
pub async fn enqueue_stats<R: BufRead>(
    db: &Db,
    reader: R,
    dedup_salt: Option<&str>,
    batch_size: usize,
    allowed: &HashSet<Registry>,
) -> Result<EnqueueStats, NroError> {
    // Guard against a zero batch size (the CLI already rejects it, but this
    // function is public): a zero would flush one entry at a time.
    let batch_size = batch_size.max(1);
    // Normalize an empty salt to "no salt" so `Some("")` cannot open a key
    // namespace distinct from content-addressed mode.
    let dedup_salt = dedup_salt.filter(|s| !s.is_empty());
    let mut stats = EnqueueStats::default();

    // Owned buffers for the current batch. They hold only the records that
    // passed the idle gate, stay in lockstep, and are cleared together at each
    // flush.
    let mut lines: Vec<String> = Vec::with_capacity(batch_size);
    let mut topics: Vec<String> = Vec::with_capacity(batch_size);
    let mut partitions: Vec<String> = Vec::with_capacity(batch_size);
    // Source delegation lines seen since the last flush. The flush boundary is
    // this counter (not `lines.len()`) so that when many records are gated out,
    // the batch still flushes on schedule instead of stalling on an almost-empty
    // queue buffer.
    let mut batched: usize = 0;

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if is_serial_line(&line) {
            stats.skipped_serial += 1;
            continue;
        }
        if is_summary_line(&line) {
            stats.skipped_summary += 1;
            continue;
        }
        if is_iana_line(&line) {
            stats.skipped_iana += 1;
            continue;
        }
        // AS numbers are not IP resources, so the RDAP dequeue worker has
        // nothing to query for them. Skipping them here keeps ~118k useless
        // rows per snapshot out of the queue; the records themselves are not
        // lost — `nro-extended-stats` stores them in `nro_asn_allocations`.
        //
        // This runs ahead of the registry routing below, so an AS-number line
        // naming an unrecognised registry is absorbed here rather than warned
        // about and parked on an inert topic. That is deliberate: such a row
        // is unqueryable either way, so parking it buys nothing. The inert-
        // topic warning below still fires for unrecognised *IP* records, which
        // is where a feed-format change actually matters.
        if is_asn_line(&line) {
            stats.skipped_asn += 1;
            continue;
        }

        // Routing + idle gate. The registry (field 0) selects the per-registry
        // topic. A field that parses to a known RIR routes to that RIR's queue
        // and is subject to the gate; an unparseable field still enqueues (under
        // its raw name) so the record is never silently dropped.
        let raw = line.split('|').next().unwrap_or_default();
        let registry = raw.parse::<Registry>().ok();
        match registry {
            Some(r) if allowed.contains(&r) => {
                lines.push(line.clone());
                topics.push(topic_for(&r));
                partitions.push(raw.to_string());
            }
            Some(_) => stats.skipped_busy += 1,
            None => {
                // Unknown registry: enqueue under the raw name so the record is
                // never silently dropped. No worker serves this topic, so it is
                // inert — but a feed-format change becomes visible here rather
                // than piling up unnoticed.
                tracing::warn!(
                    registry = raw,
                    "record has an unrecognised registry field; enqueued under an inert topic with no worker"
                );
                lines.push(line.clone());
                topics.push(format!("{NRO_TOPIC}/{raw}"));
                partitions.push(raw.to_string());
            }
        }

        batched += 1;
        if batched >= batch_size {
            flush(db, &lines, &topics, &partitions, dedup_salt, &mut stats).await?;
            lines.clear();
            topics.clear();
            partitions.clear();
            batched = 0;
        }
    }
    flush(db, &lines, &topics, &partitions, dedup_salt, &mut stats).await?;
    Ok(stats)
}

/// Insert the buffered batch idempotently and fold the counts into `stats`.
///
/// The queued lines are grouped by their per-registry topic and each topic gets
/// one batched insert (the dedup index is per `(topic, dedup_key)`), all inside
/// a single transaction so a mid-batch failure leaves no half-inserted batch.
/// In content-addressed mode (`dedup_salt = None`) the dedup key borrows the
/// payload line directly, so the hot path allocates no per-row key; only the
/// salted path builds the prefixed keys.
async fn flush(
    db: &Db,
    lines: &[String],
    topics: &[String],
    partitions: &[String],
    dedup_salt: Option<&str>,
    stats: &mut EnqueueStats,
) -> Result<(), NroError> {
    if lines.is_empty() {
        return Ok(());
    }
    debug_assert_eq!(
        lines.len(),
        topics.len(),
        "queue buffers must stay in lockstep"
    );
    debug_assert_eq!(
        lines.len(),
        partitions.len(),
        "queue buffers must stay in lockstep"
    );

    // `begin`/`commit` speak raw `sqlx::Error`; fold them into the crate's
    // `DbError` so the `?` converts to `NroError::Queue` like the rest.
    let mut tx = db
        .pool()
        .begin()
        .await
        .map_err(|e| NroError::Queue(e.into()))?;

    // Group the queued lines by topic so each per-registry queue gets one insert.
    let mut by_topic: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, topic) in topics.iter().enumerate() {
        by_topic.entry(topic.as_str()).or_default().push(i);
    }
    for (topic, idxs) in by_topic {
        // Build the dedup keys first so they outlive the `QueueItem`s that borrow
        // them. Content-addressed mode borrows the payload line (no allocation);
        // the salted path owns the prefixed key.
        let dedups: Vec<Cow<'_, str>> = idxs
            .iter()
            .map(|&i| {
                let line = lines[i].as_str();
                match dedup_salt {
                    Some(salt) => Cow::Owned(format!("{salt}\n{line}")),
                    None => Cow::Borrowed(line),
                }
            })
            .collect();
        let items: Vec<queue::QueueItem<'_>> = idxs
            .iter()
            .zip(&dedups)
            .map(|(&i, dedup)| queue::QueueItem {
                payload: lines[i].as_str(),
                partition_key: partitions[i].as_str(),
                dedup_key: Some(dedup.as_ref()),
            })
            .collect();
        let summary = queue::enqueue_batch_tx(&mut tx, topic, &items).await?;
        stats.enqueued += summary.inserted;
        stats.deduped += summary.deduped;
    }

    tx.commit().await.map_err(|e| NroError::Queue(e.into()))?;
    Ok(())
}

/// All CLI-resolved knobs for one `nro-enqueue` run, handed to the pipeline
/// (which owns file resolution, the idle gate and the enqueue). `keep_days` is
/// carried for the caller's `task_runs` retention only.
#[derive(Debug, Clone)]
pub struct EnqueueConfig {
    /// Work directory that holds the timestamped stats files.
    pub work_dir: PathBuf,
    /// Base name used to discover the latest stats file in the work directory.
    pub base_name: String,
    /// Explicit stats file to read instead of auto-discovering the latest.
    pub stats_file: Option<PathBuf>,
    /// Full-refresh: salt the per-row dedup key with the file's NRO serial so
    /// every IP delegation line of the snapshot re-enqueues. The skipped
    /// record kinds — serial / summary / iana / ASN — never do.
    pub refresh: bool,
    /// Entries buffered per insert batch.
    pub batch_size: usize,
    /// Skip the per-registry idle gate and enqueue to every registry.
    pub force: bool,
    /// Staleness ceiling (seconds) for a dequeue worker's heartbeat to still
    /// count as idle.
    pub dequeue_idle_max_secs: u64,
    /// Days of this task's own terminal run history to keep (used by the caller).
    pub keep_days: u64,
}

/// Outcome of an [`run`] pass — either a completed enqueue or a gate refusal.
#[derive(Debug)]
pub struct EnqueueReport {
    /// Per-pass counters (all zero when [`refused`](Self::refused)).
    pub stats: EnqueueStats,
    /// The stats file that was read (or would have been read).
    pub source: PathBuf,
    /// The snapshot's NRO serial, if the first line carried one.
    pub snapshot_serial: Option<String>,
    /// Human-readable dedup mode for the run detail / summary line.
    pub mode: String,
    /// Registries the gate allowed (empty when [`refused`](Self::refused)).
    pub allowed: HashSet<Registry>,
    /// Every registry's observed dequeue-worker state.
    pub dequeue_states: Vec<(Registry, WorkerState)>,
    /// `true` when the gate refused (no registry idle and `force` not set).
    pub refused: bool,
    /// Whether `force` was set.
    pub forced: bool,
}

/// Errors that abort an [`run`] pass before any report is produced.
#[derive(Debug, Error)]
pub enum EnqueueError {
    /// A stats-file format or queue-insert error.
    #[error(transparent)]
    Nro(#[from] NroError),
    /// A database error (idle-gate read or batch transaction).
    #[error(transparent)]
    Db(#[from] db::DbError),
    /// The stats file could not be opened or its first line read.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Resolve the input file, run the per-registry idle gate, and enqueue the
/// snapshot into the durable queue.
///
/// This is the orchestration the `nro-enqueue` binary used to do inline: it
/// resolves the stats file from `config`, validates the payload, derives the
/// snapshot serial and (for `refresh`) the dedup salt, reads each RIR dequeue
/// worker's live state to build the `allowed` set, and streams the records
/// through [`enqueue_stats`].
///
/// A gate refusal (no registry idle and `force` not set) is **not** an error: it
/// returns `Ok(EnqueueReport { refused: true, .. })` so the caller can still
/// record the observed states and decide the exit code. Only IO / DB / format
/// failures return `Err`.
///
/// # Errors
///
/// [`EnqueueError::Nro`] for a stats-format or queue-insert failure,
/// [`EnqueueError::Db`] for an idle-gate read failure, [`EnqueueError::Io`] when
/// the file cannot be opened or its first line read.
pub async fn run(db: &Db, config: &EnqueueConfig) -> Result<EnqueueReport, EnqueueError> {
    let stats_path = resolve_stats_file(config)?;

    // Validate the payload is NRO extended stats before touching the queue, then
    // derive the snapshot serial (reported for provenance) and the refresh salt.
    let first_line = read_first_line(&stats_path)?;
    validate_first_line(&first_line)?;
    let snapshot_serial = serial_of(&first_line).map(str::to_string);
    let dedup_salt = if config.refresh {
        Some(derive_source_serial(&first_line, &stats_path))
    } else {
        None
    };

    // Open the input before the gate so an unreadable file fails fast. A larger
    // buffer keeps the read-syscall count low over the ~57 MB stream.
    let file = std::fs::File::open(&stats_path)?;
    let reader = std::io::BufReader::with_capacity(256 * 1024, file);

    // Per-registry idle gate: read each RIR dequeue worker's live state. Only
    // registries whose worker is idle are enqueued to; a still-draining RIR's
    // records are skipped so its queue never grows by a second snapshot. The
    // observed states are recorded in the report whether or not we proceed.
    let max_stale = Duration::from_secs(config.dequeue_idle_max_secs);
    let mut allowed: HashSet<Registry> = HashSet::new();
    let mut states: Vec<(Registry, WorkerState)> = Vec::new();
    for registry in all_registries() {
        let state = taskrun::worker_state(db, &dequeue_task_for(&registry), max_stale).await?;
        if state.idle || config.force {
            allowed.insert(registry);
        }
        states.push((registry, state));
    }

    let mode = match &dedup_salt {
        Some(salt) => format!("refresh: salt {salt}"),
        None => "content-addressed dedup".to_string(),
    };

    // Refuse only when nothing could be enqueued: not forced and no worker idle.
    if !config.force && allowed.is_empty() {
        return Ok(EnqueueReport {
            stats: EnqueueStats::default(),
            source: stats_path,
            snapshot_serial,
            mode,
            allowed,
            dequeue_states: states,
            refused: true,
            forced: config.force,
        });
    }

    let stats = enqueue_stats(
        db,
        reader,
        dedup_salt.as_deref(),
        config.batch_size,
        &allowed,
    )
    .await?;

    Ok(EnqueueReport {
        stats,
        source: stats_path,
        snapshot_serial,
        mode,
        allowed,
        dequeue_states: states,
        refused: false,
        forced: config.force,
    })
}

/// Resolve which stats file to read: the explicit `stats_file`, or the latest
/// `<base>-<stamp>` file in the work directory.
fn resolve_stats_file(config: &EnqueueConfig) -> Result<PathBuf, NroError> {
    if let Some(path) = &config.stats_file {
        if !path.is_file() {
            return Err(NroError::NoStatsFile(path.clone()));
        }
        return Ok(path.clone());
    }

    let entries = std::fs::read_dir(&config.work_dir)
        .map_err(|_| NroError::NoStatsFile(config.work_dir.clone()))?;
    // Per-entry IO errors and non-UTF-8 file names are skipped during discovery.
    let names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    let latest = latest_stats_file(names.iter().map(String::as_str), &config.base_name)
        .ok_or_else(|| NroError::NoStatsFile(config.work_dir.clone()))?;
    Ok(config.work_dir.join(latest))
}

/// Derive the refresh salt from the NRO serial record (field 3 of the
/// `2|nro|<date>|<serial>|…` first line), falling back to the file name
/// plus its mtime so an in-place replaced file still yields a fresh salt.
fn derive_source_serial(first_line: &str, path: &Path) -> String {
    if let Some(serial) = serial_of(first_line) {
        return serial.to_string();
    }
    // Fall back to the file name + mtime: a plain file-name fallback would keep
    // deduping unchanged lines when a file is replaced in place, silently
    // breaking the refresh "re-queue every delegation" guarantee.
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string());
    let mtime = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(|t| t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())
        .unwrap_or(0);
    format!("{name}@{mtime}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_for_builds_the_registry_scoped_name() {
        // GIVEN each RIR
        // WHEN its queue topic is built
        // THEN it is `nro-delegations/<handle>`
        assert_eq!(topic_for(&Registry::Arin), "nro-delegations/arin");
        assert_eq!(topic_for(&Registry::Ripencc), "nro-delegations/ripencc");
        assert_eq!(topic_for(&Registry::Afrinic), "nro-delegations/afrinic");
    }

    #[test]
    fn dequeue_task_for_builds_the_worker_run_name() {
        // GIVEN each RIR
        // WHEN its dequeue worker task name is built
        // THEN it is `nro-dequeue/<handle>`
        assert_eq!(dequeue_task_for(&Registry::Apnic), "nro-dequeue/apnic");
        assert_eq!(dequeue_task_for(&Registry::Lacnic), "nro-dequeue/lacnic");
    }
}
