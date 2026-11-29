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
//! - **Partitioned by registry.** `partition_key` is the record's registry field,
//!   so the dequeue round-robins across RIRs.
//! - **Delegation tables are latest-state.** The upserts key on `network` /
//!   `(registry, asn_start)`, so re-loading a snapshot refreshes rows in place.
//!   `snapshot_serial` records which snapshot last wrote each row.
//! - Lines are read with [`BufRead::lines`], which strips the line terminator
//!   (LF or CRLF), so the field-based classifiers never see a stray `\r`.

use std::io::BufRead;

use db::{Db, nro, queue};

use crate::nro::{
    DelegationRecord, NroError, is_iana_line, is_serial_line, is_summary_line,
    parse_delegation_line,
};

/// The queue topic this pipeline produces to and the dequeue consumes from.
pub const NRO_TOPIC: &str = "nro-delegations";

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
    /// IP network rows UPSERTed into `nro_ip_networks` (inserted or updated).
    pub networks_upserted: usize,
    /// ASN allocation rows UPSERTed into `nro_asn_allocations` (inserted or
    /// updated).
    pub asns_upserted: usize,
}

/// Read `reader` line by line and enqueue every delegation entry into the
/// database queue under [`NRO_TOPIC`], while UPSERTing the parsed records into
/// the NRO delegation tables.
///
/// Blank lines are ignored; the serial / summary / iana records are counted as
/// skipped; all other lines are buffered and flushed every `batch_size` entries
/// (plus a final flush for the remainder). Each flush is one transaction that
/// inserts the queue batch and upserts the network / ASN rows together.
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
) -> Result<EnqueueStats, NroError> {
    // Guard against a zero batch size (the CLI already rejects it, but this
    // function is public): a zero would flush one entry at a time.
    let batch_size = batch_size.max(1);
    // Normalize an empty salt to "no salt" so `Some("")` cannot open a key
    // namespace distinct from content-addressed mode.
    let dedup_salt = dedup_salt.filter(|s| !s.is_empty());
    let mut stats = EnqueueStats::default();

    // Owned buffers for the current batch; the QueueItems reference these and
    // are rebuilt at each flush, so nothing outlives the loop iteration.
    let mut lines: Vec<String> = Vec::with_capacity(batch_size);
    let mut partitions: Vec<String> = Vec::with_capacity(batch_size);
    // Parsed delegation rows accumulated alongside the queue buffers, flushed
    // in the same transaction.
    let mut ip_rows: Vec<nro::NewIpNetwork> = Vec::new();
    let mut asn_rows: Vec<nro::NewAsnAllocation> = Vec::new();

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
        // The registry (field 0) is the round-robin partition key.
        let partition = line.split('|').next().unwrap_or_default().to_string();
        lines.push(line);
        partitions.push(partition);

        // Parse the same line into a delegation row for the tables. A line that
        // parses as a record contributes its network / ASN rows; a line that
        // does not (malformed) is still queued but stores nothing.
        match parse_delegation_line(lines.last().expect("just pushed")) {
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

        if lines.len() >= batch_size {
            flush(
                db,
                &lines,
                &partitions,
                dedup_salt,
                &ip_rows,
                &asn_rows,
                &mut stats,
            )
            .await?;
            lines.clear();
            partitions.clear();
            ip_rows.clear();
            asn_rows.clear();
        }
    }
    flush(
        db,
        &lines,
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
/// the two stores never diverge mid-batch. In content-addressed mode
/// (`dedup_salt = None`) the dedup key borrows the payload line directly, so
/// the hot path allocates no per-row key; only the salted path builds the
/// prefixed keys.
#[allow(clippy::too_many_arguments)]
async fn flush(
    db: &Db,
    lines: &[String],
    partitions: &[String],
    dedup_salt: Option<&str>,
    ip_rows: &[nro::NewIpNetwork],
    asn_rows: &[nro::NewAsnAllocation],
    stats: &mut EnqueueStats,
) -> Result<(), NroError> {
    if lines.is_empty() {
        return Ok(());
    }
    debug_assert_eq!(
        lines.len(),
        partitions.len(),
        "batch buffers must stay in lockstep"
    );
    let keys: Vec<String> = match dedup_salt {
        Some(salt) => lines.iter().map(|line| format!("{salt}\n{line}")).collect(),
        None => Vec::new(),
    };
    let items: Vec<queue::QueueItem<'_>> = lines
        .iter()
        .zip(partitions)
        .enumerate()
        .map(|(i, (line, partition))| queue::QueueItem {
            payload: line,
            partition_key: partition,
            dedup_key: Some(match dedup_salt {
                Some(_) => keys[i].as_str(),
                None => line.as_str(),
            }),
        })
        .collect();

    // `begin`/`commit` speak raw `sqlx::Error`; fold them into the crate's
    // `DbError` so the `?` converts to `NroError::Queue` like the rest.
    let mut tx = db
        .pool()
        .begin()
        .await
        .map_err(|e| NroError::Queue(e.into()))?;
    let summary = queue::enqueue_batch_tx(&mut tx, NRO_TOPIC, &items).await?;
    let networks = nro::upsert_ip_networks_tx(&mut tx, ip_rows).await?;
    let asns = nro::upsert_asn_allocations_tx(&mut tx, asn_rows).await?;
    tx.commit().await.map_err(|e| NroError::Queue(e.into()))?;

    stats.enqueued += summary.inserted;
    stats.deduped += summary.deduped;
    stats.networks_upserted += networks as usize;
    stats.asns_upserted += asns as usize;
    Ok(())
}
