//! Run-history / dashboard store (the `task_runs` table).
//!
//! One row per run of a named support task (`nro-enqueue`, `nro-dequeue`,
//! `nro-extended-stats`, `psl-extract`, …) so the binaries can publish a
//! machine-readable summary of what they did, and so one task can observe
//! another's live state.
//!
//! Two run shapes share the table:
//! - **One-shot tasks** (enqueue, download, extract) go
//!   `running → completed | failed` around the work.
//! - **Persistent workers** (`nro-dequeue` serve mode) keep a single live row
//!   that flips between `running` (claimed work this round) and `idle` (an
//!   empty round), bumping `heartbeat_at` every round. A crashed worker stops
//!   heartbeating, so `idle` + a stale heartbeat is distinguishable from a
//!   genuinely idle one — which is exactly what [`worker_is_idle`] checks.
//!
//! The `detail` column is `jsonb`, bound as text with a `::jsonb` cast and read
//! back via `detail::text` (same convention as [`crate::results`]), so this
//! crate keeps `serde_json` out of its API; callers serialize their own stats.
//!
//! Schema rationale (the run shapes, the heartbeat contract, and the index
//! layout): `crates/db/migrations/README.md#task_runs`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::{FromRow, Type};
use strum::{Display, EnumIter, EnumString};

use crate::error::Result;
use crate::pool::Db;

/// Run lifecycle status (the `task_runs.status` Postgres enum).
///
/// The `sqlx` mapping stores each variant as its lowercase name, matching the
/// `task_run_status` enum in the migration; `strum` adds the string conversions
/// (`Display` / `EnumString`) and `EnumIter` for exhaustive iteration.
///
/// Two run shapes share the table:
/// - **One-shot tasks** (enqueue, download, extract) go
///   `Running → Completed | Failed` around the work.
/// - **Persistent workers** (`nro-dequeue` serve mode) keep a single live row
///   that flips between `Running` (claimed work this round) and `Idle` (an
///   empty round), bumping `heartbeat_at` every round. A crashed worker stops
///   heartbeating, so `Idle` + a stale heartbeat is distinguishable from a
///   genuinely idle one — which is exactly what [`worker_is_idle`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, EnumIter)]
#[sqlx(type_name = "task_run_status", rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum TaskRunStatus {
    /// Actively working (or a one-shot task in progress).
    Running,
    /// A persistent worker's reported state after an empty claim round.
    Idle,
    /// A one-shot task finished successfully.
    Completed,
    /// A run that ended in failure.
    Failed,
}

/// A recorded run of a support task.
#[derive(Debug, Clone, FromRow)]
pub struct TaskRun {
    /// Primary key.
    pub id: i64,
    /// The task name this row belongs to (e.g. `nro-dequeue`).
    pub task: String,
    /// Lifecycle status — see [`TaskRunStatus`].
    pub status: TaskRunStatus,
    /// When the run started.
    pub started_at: DateTime<Utc>,
    /// Last time the run asserted liveness (status transition or worker round).
    pub heartbeat_at: DateTime<Utc>,
    /// Set once the run reached a terminal state.
    pub finished_at: Option<DateTime<Utc>>,
    /// The per-task summary document as JSON text (the `jsonb` `detail` column).
    pub detail: String,
    /// Failure message for terminal `failed` runs.
    pub error: Option<String>,
}

/// Insert a fresh `running` row for `task` and return its id.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn start_run(db: &Db, task: &str) -> Result<i64> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO task_runs (task, status)
         VALUES ($1, $2)
         RETURNING id",
    )
    .bind(task)
    .bind(TaskRunStatus::Running)
    .fetch_one(db.pool())
    .await?;
    Ok(id)
}

/// Bump `heartbeat_at` to `now()` and move the run to `status`.
///
/// A persistent worker calls this every round with [`TaskRunStatus::Idle`] after
/// an empty claim and [`TaskRunStatus::Running`] after a productive one; the
/// heartbeat is what lets observers tell "idle" apart from "dead".
///
/// The update is guarded by `finished_at IS NULL`: a late or retried heartbeat
/// can never resurrect a run that has already reached a terminal state.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn heartbeat(db: &Db, run_id: i64, status: TaskRunStatus) -> Result<()> {
    sqlx::query(
        "UPDATE task_runs
         SET status = $2, heartbeat_at = now()
         WHERE id = $1 AND finished_at IS NULL",
    )
    .bind(run_id)
    .bind(status)
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Mark the run terminal: set `status`, `finished_at`, the `detail` summary
/// and an optional `error` message.
///
/// `detail_json` must be valid JSON (it is cast to `jsonb`); pass `"{}"` when
/// there is nothing to record.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure
/// (e.g. `detail_json` not being valid JSON for the `jsonb` column).
pub async fn finish_run(
    db: &Db,
    run_id: i64,
    status: TaskRunStatus,
    detail_json: &str,
    error: Option<&str>,
) -> Result<()> {
    sqlx::query(
        "UPDATE task_runs
         SET status = $2, finished_at = now(), heartbeat_at = now(),
             detail = $3::jsonb, error = $4
         WHERE id = $1",
    )
    .bind(run_id)
    .bind(status)
    .bind(detail_json)
    .bind(error)
    .execute(db.pool())
    .await?;
    Ok(())
}

/// The most recent run of `task`, regardless of status.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn latest_run(db: &Db, task: &str) -> Result<Option<TaskRun>> {
    let row = sqlx::query_as::<_, TaskRun>(
        "SELECT id, task, status, started_at, heartbeat_at, finished_at,
                detail::text AS detail, error
         FROM task_runs
         WHERE task = $1
         ORDER BY started_at DESC, id DESC
         LIMIT 1",
    )
    .bind(task)
    .fetch_optional(db.pool())
    .await?;
    Ok(row)
}

/// The `limit` most recent runs of `task`, newest first (dashboard listing).
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn recent_runs(db: &Db, task: &str, limit: i64) -> Result<Vec<TaskRun>> {
    let rows = sqlx::query_as::<_, TaskRun>(
        "SELECT id, task, status, started_at, heartbeat_at, finished_at,
                detail::text AS detail, error
         FROM task_runs
         WHERE task = $1
         ORDER BY started_at DESC, id DESC
         LIMIT $2",
    )
    .bind(task)
    .bind(limit)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}

/// The latest run of `task` together with the server-side idle verdict, in a
/// single atomic read.
///
/// Returns `None` when the task has never run. The `idle` flag is computed by
/// Postgres (status `idle` **and** heartbeat within `max_stale`), so the row
/// and the verdict can never disagree — unlike calling [`latest_run`] and
/// [`worker_is_idle`] separately, which can straddle a concurrent new run.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn latest_run_idle(
    db: &Db,
    task: &str,
    max_stale: Duration,
) -> Result<Option<(TaskRun, bool)>> {
    let stale_secs = max_stale.as_secs_f64();
    let row = sqlx::query_as::<_, IdleRow>(
        "SELECT t.*, t.status = $2
             AND t.heartbeat_at > now() - make_interval(secs => $3::double precision) AS idle
         FROM (
             SELECT id, task, status, started_at, heartbeat_at, finished_at,
                    detail::text AS detail, error
             FROM task_runs
             WHERE task = $1
             ORDER BY started_at DESC, id DESC
             LIMIT 1
         ) t",
    )
    .bind(task)
    .bind(TaskRunStatus::Idle)
    .bind(stale_secs)
    .fetch_optional(db.pool())
    .await?;
    Ok(row.map(|r| {
        let idle = r.idle;
        (r.into_run(), idle)
    }))
}

/// Private row shape for [`latest_run_idle`]: the [`TaskRun`] columns plus the
/// server-side `idle` verdict (a struct can't be a tuple element in `FromRow`).
#[derive(Debug, FromRow)]
struct IdleRow {
    id: i64,
    task: String,
    status: TaskRunStatus,
    started_at: DateTime<Utc>,
    heartbeat_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
    detail: String,
    error: Option<String>,
    idle: bool,
}

impl IdleRow {
    fn into_run(self) -> TaskRun {
        TaskRun {
            id: self.id,
            task: self.task,
            status: self.status,
            started_at: self.started_at,
            heartbeat_at: self.heartbeat_at,
            finished_at: self.finished_at,
            detail: self.detail,
            error: self.error,
        }
    }
}

/// Whether the latest run of `task` reports `idle` **and** its heartbeat is
/// no older than `max_stale`.
///
/// Returns `false` when the task has never run, when its latest run is not
/// `idle`, or when the heartbeat is stale — the last case meaning the worker
/// died rather than went idle.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn worker_is_idle(db: &Db, task: &str, max_stale: Duration) -> Result<bool> {
    let stale_secs = max_stale.as_secs_f64();
    let is_idle: Option<bool> = sqlx::query_scalar(
        "SELECT status = $2 AND heartbeat_at > now() - make_interval(secs => $3::double precision)
         FROM task_runs
         WHERE task = $1
         ORDER BY started_at DESC, id DESC
         LIMIT 1",
    )
    .bind(task)
    .bind(TaskRunStatus::Idle)
    .bind(stale_secs)
    .fetch_optional(db.pool())
    .await?;
    Ok(is_idle.unwrap_or(false))
}

/// Delete this task's terminal (`completed` / `failed`) runs finished more
/// than `older_than` ago; returns how many rows were removed.
///
/// Live rows (`running` / `idle`) are never touched, so pruning can never
/// erase the state an observer is waiting on.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn prune_terminal(db: &Db, task: &str, older_than: Duration) -> Result<u64> {
    let secs = older_than.as_secs_f64();
    let res = sqlx::query(
        "DELETE FROM task_runs
         WHERE task = $1
           AND status IN ($2, $3)
           AND finished_at < now() - make_interval(secs => $4::double precision)",
    )
    .bind(task)
    .bind(TaskRunStatus::Completed)
    .bind(TaskRunStatus::Failed)
    .bind(secs)
    .execute(db.pool())
    .await?;
    Ok(res.rows_affected())
}
