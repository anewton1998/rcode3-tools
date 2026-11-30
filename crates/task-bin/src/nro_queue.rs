//! Enqueue pipeline for the `nro-enqueue` support binary.
//!
//! Reads the pipe-delimited NRO extended-stats stream and, per batch:
//! 1. pushes every per-RIR delegation entry into the durable Postgres job queue
//!    (the `db` crate's generic [`queue`]), and
//! 2. UPSERTs the parsed records into the NRO delegation tables
//!    ([`db::nro`]) — IP networks and ASN allocations keyed to their holding
//!    organization `(registry, reg_id)`.
//!
//! The serial, aggregate-summary and IANA-reserved records are skipped via the
//! pure classifiers in [`crate::nro`].
//!
//! Design notes:
//! - **DB-backed, async.** Each batch is one transaction: a single
//!   `INSERT .. ON CONFLICT DO NOTHING` against `queue_jobs` plus the network /
//!   ASN upserts, so the queue and the delegation tables advance together and a
//!   mid-batch failure leaves neither half-written.
//! - **Content-addressed dedup.** By default (`dedup_salt = None`) every row's
//!   `dedup_key` is the record line itself. The extended-stats line carries a
//!   per-record integrity hash, so a delegation that is byte-identical across
//!   snapshots is enqueued once ever; a changed record (new hash, status or
//!   country) is a new key and re-enqueues.
//! - **Dedup memory lives in the rows.** That "once ever" property depends on
//!   `queue_jobs` rows never being deleted: pruning `done` rows erases the
//!   dedup memory and the next run re-enqueues the whole snapshot. When a
//!   record changes, its old and new versions coexist in the queue; the
//!   consumer resolves them by address UPSERT (last-write-wins).
//! - **Refresh mode.** `dedup_salt = Some(salt)` (typically the file's NRO
//!   serial) prefixes the key, so a full-refresh run re-queues every line of
//!   the snapshot even if its records were already seen. The same salt twice is
//!   still a no-op, so refresh runs stay idempotent per snapshot.
//! - **Separate queue per registry.** Each record is enqueued under a
//!   registry-scoped topic (`nro-delegations/<registry>`, see [`topic_for`]), so
//!   every RIR has its own durable queue that a dedicated worker drains and
//!   rate-limits independently. The `partition_key` mirrors the registry handle
//!   for observability.
//! - **Per-registry idle gate.** The caller passes an `allowed` set of registries
//!   (the ones whose dequeue worker is idle); records for a registry outside that
//!   set are **not** enqueued (counted as `skipped_busy`) so a still-draining
//!   RIR never gets a second snapshot piled on. The delegation-table upserts are
//!   **not** gated — they are cheap latest-state reference data, not the
//!   rate-limited resource.
//! - **Delegation tables are latest-state.** The upserts key on `network` /
//!   `(registry, asn_start)`, so re-loading a snapshot refreshes rows in place.
//!   `snapshot_serial` records which snapshot last wrote each row.
//! - Lines are read with [`BufRead::lines`], which strips the line terminator
//!   (LF or CRLF), so the field-based classifiers never see a stray `\r`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::BufRead;

use db::{Db, nro, queue, results::Registry};

use crate::nro::{
    DelegationRecord, NroError, is_iana_line, is_serial_line, is_summary_line,
    parse_delegation_line,
};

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
    /// Delegation records NOT enqueued because their registry's dequeue worker
    /// was not idle (the per-registry idle gate). Their reference-table rows are
    /// still UPSERTed.
    pub skipped_busy: usize,
    /// IP network rows UPSERTed into `nro_ip_networks` (inserted or updated).
    pub networks_upserted: usize,
    /// ASN allocation rows UPSERTed into `nro_asn_allocations` (inserted or
    /// updated).
    pub asns_upserted: usize,
}

/// Read `reader` line by line and enqueue every delegation entry into its
/// per-registry queue topic, while UPSERTing the parsed records into the NRO
/// delegation tables.
///
/// Blank lines are ignored; the serial / summary / iana records are counted as
/// skipped; all other lines are buffered and flushed every `batch_size` entries
/// (plus a final flush for the remainder). Each flush is one transaction that
/// inserts the queue batch (grouped by topic) and upserts the network / ASN rows
/// together.
///
/// `allowed` is the per-registry idle gate: a record whose registry is in the set
/// is enqueued under `topic_for(registry)`; a record whose registry is outside it
/// is **not** enqueued (counted as [`EnqueueStats::skipped_busy`]) so a
/// still-draining RIR's queue never grows by a second snapshot. A record whose
/// registry field does not parse to a known RIR is still enqueued (under its raw
/// name) so it is never silently dropped — it simply has no worker to drain it.
/// The delegation-table upserts are **never** gated.
///
/// `dedup_salt` scopes the per-row dedup key: `None` content-addresses each
/// row by its line (unchanged records never re-enqueue across snapshots),
/// while `Some(salt)` prefixes the key so a full-refresh run re-queues the
/// whole snapshot. `snapshot_serial` is recorded as provenance on every
/// delegation row written.
///
/// # Errors
///
/// Returns [`NroError::Read`] if the stream cannot be read and
/// [`NroError::Queue`] if a batch transaction fails.
pub async fn enqueue_stats<R: BufRead>(
    db: &Db,
    reader: R,
    dedup_salt: Option<&str>,
    snapshot_serial: Option<&str>,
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

    // Owned buffers for the current batch. The queue buffers (`lines`/`topics`/
    // `partitions`) hold only the records that passed the idle gate; the
    // delegation rows (`ip_rows`/`asn_rows`) hold every parsed record because the
    // reference-table upserts are never gated. All are cleared together at each
    // flush.
    let mut lines: Vec<String> = Vec::with_capacity(batch_size);
    let mut topics: Vec<String> = Vec::with_capacity(batch_size);
    let mut partitions: Vec<String> = Vec::with_capacity(batch_size);
    let mut ip_rows: Vec<nro::NewIpNetwork> = Vec::new();
    let mut asn_rows: Vec<nro::NewAsnAllocation> = Vec::new();
    // Source delegation lines seen since the last flush. The flush boundary is
    // this counter (not `lines.len()`) so that when many records are gated out,
    // the ungated upsert rows still flush on schedule instead of accumulating.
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

        // Parse the same line into a delegation row for the tables. A line that
        // parses as a record contributes its network / ASN rows; a line that
        // does not (malformed) stores nothing. This runs regardless of the idle
        // gate — reference data always advances to the latest snapshot.
        match parse_delegation_line(&line) {
            Some(DelegationRecord::Ip {
                registry,
                cc,
                nets,
                record_date,
                status,
                reg_id,
                record_count,
            }) => {
                for net in nets {
                    ip_rows.push(nro::NewIpNetwork {
                        registry,
                        reg_id: reg_id.clone(),
                        network: net,
                        cc: cc.clone(),
                        status: status.clone(),
                        record_date,
                        record_count,
                        snapshot_serial: snapshot_serial.map(str::to_string),
                    });
                }
            }
            Some(DelegationRecord::Asn {
                registry,
                cc,
                start,
                end,
                record_date,
                status,
                reg_id,
            }) => {
                asn_rows.push(nro::NewAsnAllocation {
                    registry,
                    reg_id,
                    asn_start: start,
                    asn_end: end,
                    cc,
                    status,
                    record_date,
                    snapshot_serial: snapshot_serial.map(str::to_string),
                });
            }
            None => {}
        }

        batched += 1;
        if batched >= batch_size {
            flush(
                db,
                &lines,
                &topics,
                &partitions,
                dedup_salt,
                &ip_rows,
                &asn_rows,
                &mut stats,
            )
            .await?;
            lines.clear();
            topics.clear();
            partitions.clear();
            ip_rows.clear();
            asn_rows.clear();
            batched = 0;
        }
    }
    flush(
        db,
        &lines,
        &topics,
        &partitions,
        dedup_salt,
        &ip_rows,
        &asn_rows,
        &mut stats,
    )
    .await?;
    Ok(stats)
}

/// Insert the buffered batch idempotently and fold the counts into `stats`.
///
/// The queue insert and the delegation-table upserts run in one transaction so
/// the two stores never diverge mid-batch. The queued lines are grouped by their
/// per-registry topic and each topic gets one batched insert (the dedup index is
/// per `(topic, dedup_key)`). In content-addressed mode (`dedup_salt = None`) the
/// dedup key borrows the payload line directly, so the hot path allocates no
/// per-row key; only the salted path builds the prefixed keys.
#[allow(clippy::too_many_arguments)]
async fn flush(
    db: &Db,
    lines: &[String],
    topics: &[String],
    partitions: &[String],
    dedup_salt: Option<&str>,
    ip_rows: &[nro::NewIpNetwork],
    asn_rows: &[nro::NewAsnAllocation],
    stats: &mut EnqueueStats,
) -> Result<(), NroError> {
    // A batch can legitimately have no queued lines (every record gated out) but
    // still carry upsert rows, so only skip when all three buffers are empty.
    if lines.is_empty() && ip_rows.is_empty() && asn_rows.is_empty() {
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

    let networks = nro::upsert_ip_networks_tx(&mut tx, ip_rows).await?;
    let asns = nro::upsert_asn_allocations_tx(&mut tx, asn_rows).await?;
    tx.commit().await.map_err(|e| NroError::Queue(e.into()))?;

    stats.networks_upserted += networks as usize;
    stats.asns_upserted += asns as usize;
    Ok(())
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
