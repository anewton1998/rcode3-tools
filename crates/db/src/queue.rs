//! A generic, durable job queue backed by the `queue_jobs` table.
//!
//! Commentary: `crates/db/src/README.md#queue`.
//! Schema rationale: `crates/db/migrations/README.md#queue_jobs`.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::{FromRow, Postgres, Transaction, Type};
use strum::{Display, EnumIter, EnumString};

use crate::error::Result;
use crate::pool::Db;

/// Lifecycle status of a queued job (the `queue_jobs.status` Postgres enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, EnumIter)]
#[sqlx(type_name = "job_status", rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum JobStatus {
    /// Waiting to be claimed.
    Pending,
    /// Claimed by a worker (holds a lease).
    Running,
    /// Completed successfully.
    Done,
    /// Attempts exhausted; terminal failure.
    Failed,
}

/// A claimed or peeked queue row.
#[derive(Debug, Clone, FromRow)]
pub struct Job {
    /// Primary key.
    pub id: i64,
    /// Logical queue name.
    pub topic: String,
    /// The opaque work payload.
    pub payload: String,
    /// Round-robin grouping key.
    pub partition_key: String,
    /// Number of times this row has been claimed (>= 1 once claimed).
    pub attempts: i32,
    /// Lease expiry while `running`; `None` when free.
    pub locked_until: Option<DateTime<Utc>>,
    /// Row creation time.
    pub created_at: DateTime<Utc>,
}

/// One item to insert via [`enqueue_batch`].
#[derive(Debug, Clone, Copy)]
pub struct QueueItem<'a> {
    /// The opaque work payload.
    pub payload: &'a str,
    /// Round-robin grouping key.
    pub partition_key: &'a str,
    /// Optional idempotency key (see the partial unique index).
    pub dedup_key: Option<&'a str>,
}

/// Outcome of a batch enqueue: how many rows landed vs were deduped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnqueueSummary {
    /// Rows actually inserted.
    pub inserted: usize,
    /// Items skipped because their `dedup_key` already existed.
    pub deduped: usize,
}

/// Outcome of [`mark_failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobOutcome {
    /// Attempts remain: the row is back to `pending` with a retry lease.
    Requeued,
    /// Attempts exhausted: the row is terminal `failed`.
    Failed,
}

/// Insert a single job. Returns the new row id, or `None` if a matching
/// `dedup_key` already existed (no-op).
pub async fn enqueue(
    db: &Db,
    topic: &str,
    payload: &str,
    partition_key: &str,
    dedup_key: Option<&str>,
) -> Result<Option<i64>> {
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO queue_jobs (topic, payload, partition_key, dedup_key)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
         RETURNING id",
    )
    .bind(topic)
    .bind(payload)
    .bind(partition_key)
    .bind(dedup_key)
    .fetch_optional(db.pool())
    .await?;
    Ok(id)
}

/// Insert many jobs in one statement, skipping any whose `dedup_key` collides.
pub async fn enqueue_batch(
    db: &Db,
    topic: &str,
    items: &[QueueItem<'_>],
) -> Result<EnqueueSummary> {
    if items.is_empty() {
        return Ok(EnqueueSummary::default());
    }
    let payloads: Vec<&str> = items.iter().map(|i| i.payload).collect();
    let partitions: Vec<&str> = items.iter().map(|i| i.partition_key).collect();
    let dedups: Vec<Option<&str>> = items.iter().map(|i| i.dedup_key).collect();

    let inserted = sqlx::query(
        "INSERT INTO queue_jobs (topic, payload, partition_key, dedup_key)
         SELECT $1, v.payload, v.partition_key, v.dedup_key
         FROM UNNEST($2::text[], $3::text[], $4::text[])
             AS v(payload, partition_key, dedup_key)
         ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING",
    )
    .bind(topic)
    .bind(&payloads)
    .bind(&partitions)
    .bind(&dedups)
    .execute(db.pool())
    .await?;

    let inserted = inserted.rows_affected() as usize;
    Ok(EnqueueSummary {
        inserted,
        deduped: items.len() - inserted,
    })
}

/// [`enqueue_batch`] variant that runs inside a caller-supplied transaction, so
/// the queue insert can be atomic with related writes (e.g. populating the NRO
/// delegation tables in the same batch).
pub async fn enqueue_batch_tx(
    tx: &mut Transaction<'_, Postgres>,
    topic: &str,
    items: &[QueueItem<'_>],
) -> Result<EnqueueSummary> {
    if items.is_empty() {
        return Ok(EnqueueSummary::default());
    }
    let payloads: Vec<&str> = items.iter().map(|i| i.payload).collect();
    let partitions: Vec<&str> = items.iter().map(|i| i.partition_key).collect();
    let dedups: Vec<Option<&str>> = items.iter().map(|i| i.dedup_key).collect();

    let inserted = sqlx::query(
        "INSERT INTO queue_jobs (topic, payload, partition_key, dedup_key)
         SELECT $1, v.payload, v.partition_key, v.dedup_key
         FROM UNNEST($2::text[], $3::text[], $4::text[])
             AS v(payload, partition_key, dedup_key)
         ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING",
    )
    .bind(topic)
    .bind(&payloads)
    .bind(&partitions)
    .bind(&dedups)
    .execute(&mut **tx)
    .await?;

    let inserted = inserted.rows_affected() as usize;
    Ok(EnqueueSummary {
        inserted,
        deduped: items.len() - inserted,
    })
}

/// Claim up to `limit` jobs, **one per `partition_key`** (round-robin), taking a
/// `lease`-long lock and incrementing `attempts`.
///
/// `start_after` rotates the partition ordering: partitions strictly greater than
/// it are served first. Pass `None` (or the last `partition_key` served in the
/// previous round) to rotate — see the README for why.
pub async fn claim_one_per_partition(
    db: &Db,
    topic: &str,
    limit: i64,
    lease: Duration,
    start_after: Option<&str>,
) -> Result<Vec<Job>> {
    let lease_secs = lease.as_secs_f64();
    let jobs = sqlx::query_as::<_, Job>(
        "WITH claimed AS (
             SELECT j.id
             FROM (
                 SELECT DISTINCT partition_key
                 FROM queue_jobs
                 WHERE topic = $1
                   AND status IN ('pending', 'running')
                   AND (locked_until IS NULL OR locked_until <= now())
             ) p
             CROSS JOIN LATERAL (
                 SELECT id
                 FROM queue_jobs q
                 WHERE q.topic = $1
                   AND q.partition_key = p.partition_key
                   AND q.status IN ('pending', 'running')
                   AND (q.locked_until IS NULL OR q.locked_until <= now())
                 ORDER BY q.id
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED
             ) j
             ORDER BY (p.partition_key > $4) DESC NULLS LAST, p.partition_key
             LIMIT $2
         )
         UPDATE queue_jobs
         SET status = 'running',
             attempts = attempts + 1,
             locked_until = now() + make_interval(secs => $3::double precision),
             updated_at = now()
         FROM claimed
         WHERE queue_jobs.id = claimed.id
         RETURNING queue_jobs.id, queue_jobs.topic, queue_jobs.payload,
                   queue_jobs.partition_key, queue_jobs.attempts,
                   queue_jobs.locked_until, queue_jobs.created_at",
    )
    .bind(topic)
    .bind(limit)
    .bind(lease_secs)
    .bind(start_after)
    .fetch_all(db.pool())
    .await?;
    Ok(jobs)
}

/// Claim up to `limit` jobs from a single `topic` (FIFO by `id`), taking a
/// `lease`-long lock and incrementing `attempts`.
///
/// Unlike [`claim_one_per_partition`] this makes no attempt to interleave
/// partitions: it simply drains the oldest claimable rows of one topic.
pub async fn claim_many(db: &Db, topic: &str, limit: i64, lease: Duration) -> Result<Vec<Job>> {
    let lease_secs = lease.as_secs_f64();
    let jobs = sqlx::query_as::<_, Job>(
        "WITH claimed AS (
             SELECT id
             FROM queue_jobs
             WHERE topic = $1
               AND status IN ('pending', 'running')
               AND (locked_until IS NULL OR locked_until <= now())
             ORDER BY id
             LIMIT $2
             FOR UPDATE SKIP LOCKED
         )
         UPDATE queue_jobs
         SET status = 'running',
             attempts = attempts + 1,
             locked_until = now() + make_interval(secs => $3::double precision),
             updated_at = now()
         FROM claimed
         WHERE queue_jobs.id = claimed.id
         RETURNING queue_jobs.id, queue_jobs.topic, queue_jobs.payload,
                   queue_jobs.partition_key, queue_jobs.attempts,
                   queue_jobs.locked_until, queue_jobs.created_at",
    )
    .bind(topic)
    .bind(limit)
    .bind(lease_secs)
    .fetch_all(db.pool())
    .await?;
    Ok(jobs)
}

/// Non-mutating counterpart of [`claim_one_per_partition`]: peek one pending job
/// per partition without locking or changing status (for dry-run scheduling).
pub async fn peek_one_per_partition(db: &Db, topic: &str, limit: i64) -> Result<Vec<Job>> {
    let jobs = sqlx::query_as::<_, Job>(
        "SELECT q.id, q.topic, q.payload, q.partition_key, q.attempts,
                q.locked_until, q.created_at
         FROM (
             SELECT DISTINCT partition_key
             FROM queue_jobs
             WHERE topic = $1
               AND status = 'pending'
               AND (locked_until IS NULL OR locked_until <= now())
         ) p
         CROSS JOIN LATERAL (
             SELECT * FROM queue_jobs q
             WHERE q.topic = $1
               AND q.partition_key = p.partition_key
               AND q.status = 'pending'
               AND (q.locked_until IS NULL OR q.locked_until <= now())
             ORDER BY q.id
             LIMIT 1
         ) q
         ORDER BY p.partition_key
         LIMIT $2",
    )
    .bind(topic)
    .bind(limit)
    .fetch_all(db.pool())
    .await?;
    Ok(jobs)
}

/// Mark a job successfully completed.
pub async fn mark_done(db: &Db, id: i64) -> Result<()> {
    sqlx::query(
        "UPDATE queue_jobs
         SET status = 'done', locked_until = NULL, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Record a failure for a claimed job: terminal `failed` once `max_attempts` is
/// reached, otherwise back to `pending` with a `retry_after` lease (backoff) so
/// it is not immediately re-claimed.
pub async fn mark_failed(
    db: &Db,
    id: i64,
    max_attempts: i32,
    retry_after: Duration,
    error: &str,
) -> Result<JobOutcome> {
    let retry_secs = retry_after.as_secs_f64();
    let status: JobStatus = sqlx::query_scalar(
        "UPDATE queue_jobs
         SET status = (CASE WHEN attempts >= $2 THEN 'failed' ELSE 'pending' END)::job_status,
             locked_until = CASE
                 WHEN attempts >= $2 THEN NULL
                 ELSE now() + make_interval(secs => $3::double precision)
             END,
             last_error = $4,
             updated_at = now()
         WHERE id = $1
         RETURNING status",
    )
    .bind(id)
    .bind(max_attempts)
    .bind(retry_secs)
    .bind(error)
    .fetch_one(db.pool())
    .await?;

    Ok(if status == JobStatus::Failed {
        JobOutcome::Failed
    } else {
        JobOutcome::Requeued
    })
}

/// Extend the lease on a still-`running` job to `now + lease`.
///
/// Call this just before a long-running unit of work so the held time never
/// exceeds one item's work — otherwise a slow batch can outlive the lease taken
/// at claim time and let a peer re-claim a row still being processed.
pub async fn renew_lease(db: &Db, id: i64, lease: Duration) -> Result<()> {
    sqlx::query(
        "UPDATE queue_jobs
         SET locked_until = now() + make_interval(secs => $2::double precision), updated_at = now()
         WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(lease.as_secs_f64())
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Return claimed-but-unprocessed jobs to `pending`, clearing their lease and
/// undoing the `attempts` bump the claim applied (so a row that was never really
/// processed does not burn retry budget).
///
/// Only rows still in `running` are touched, so this never clobbers a job that
/// was already marked `done`/`failed`. Returns the number of rows released.
pub async fn release(db: &Db, ids: &[i64]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let res = sqlx::query(
        "UPDATE queue_jobs
         SET status = 'pending', attempts = attempts - 1, locked_until = NULL, updated_at = now()
         WHERE id = ANY($1) AND status = 'running'",
    )
    .bind(ids)
    .execute(db.pool())
    .await?;
    Ok(res.rows_affected())
}

/// Count rows for `topic` grouped by status.
pub async fn count_by_status(db: &Db, topic: &str) -> Result<HashMap<JobStatus, i64>> {
    let rows: Vec<(JobStatus, i64)> =
        sqlx::query_as("SELECT status, COUNT(*) FROM queue_jobs WHERE topic = $1 GROUP BY status")
            .bind(topic)
            .fetch_all(db.pool())
            .await?;
    Ok(rows.into_iter().collect())
}

/// Count terminal (`done` / `failed`) jobs that reached their terminal state
/// more than `older_than` ago, optionally restricted to one `topic`
/// (`None` = every topic). Dry-run counterpart of [`purge_terminal`].
pub async fn count_terminal(db: &Db, older_than: Duration, topic: Option<&str>) -> Result<u64> {
    let secs = older_than.as_secs_f64();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM queue_jobs
         WHERE status IN ('done', 'failed')
           AND updated_at < now() - make_interval(secs => $1::double precision)
           AND ($2::text IS NULL OR topic = $2)",
    )
    .bind(secs)
    .bind(topic)
    .fetch_one(db.pool())
    .await?;
    Ok(count as u64)
}

/// Delete terminal (`done` / `failed`) jobs that reached their terminal state
/// more than `older_than` ago, optionally restricted to one `topic`
/// (`None` = every topic), and return the total rows removed.
///
/// # Errors
///
/// Returns [`DbError::Config`](crate::error::DbError::Config) if `batch_size`
/// is `0` or too large to bind as the `LIMIT` value.
pub async fn purge_terminal(
    db: &Db,
    older_than: Duration,
    batch_size: u64,
    topic: Option<&str>,
) -> Result<u64> {
    // Reject the degenerate batch up front: `LIMIT 0` would delete nothing yet
    // return `Ok(0)`, which a caller would misread as "nothing to purge".
    // `try_from` also rejects a value too large for the `LIMIT` binding rather
    // than wrapping to a negative `LIMIT` that Postgres would error on.
    let batch = i64::try_from(batch_size)
        .map_err(|_| crate::DbError::config("batch_size must fit in i64"))?;
    if batch < 1 {
        return Err(crate::DbError::config("batch_size must be >= 1"));
    }
    let secs = older_than.as_secs_f64();
    let mut total: u64 = 0;
    loop {
        let res = sqlx::query(
            "DELETE FROM queue_jobs
             WHERE id IN (
                 SELECT id FROM queue_jobs
                 WHERE status IN ('done', 'failed')
                   AND updated_at < now() - make_interval(secs => $1::double precision)
                   AND ($2::text IS NULL OR topic = $2)
                 LIMIT $3
             )",
        )
        .bind(secs)
        .bind(topic)
        .bind(batch)
        .execute(db.pool())
        .await?;
        let removed = res.rows_affected();
        total += removed;
        if removed == 0 {
            break;
        }
    }
    Ok(total)
}
