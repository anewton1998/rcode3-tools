//! Thin run-recording helpers over [`db::task_runs`] for the support binaries.
//!
//! Keeps the binaries free of the prune/serialize boilerplate so they stay
//! thin, in two shapes matching the two binary styles:
//!
//! - **Async binaries** (`nro-enqueue`, `nro-dequeue`) already hold a [`Db`]
//!   and run on a tokio runtime; they call the free [`start`] / [`finish`]
//!   functions.
//! - **Synchronous binaries that may run offline** (`psl-extract`) have no
//!   runtime and treat the database as optional. They use [`SyncRecorder`],
//!   which owns a small current-thread runtime and degrades to a no-op when
//!   no database is configured or it is unreachable.
//! - **Synchronous binaries that require one** (`nro-extended-stats`) use
//!   [`RequiredRecorder`]: the same runtime shape, but a setup failure is
//!   returned instead of degraded, and the accessors are infallible by type.
//!   A binary whose real work *is* the database must not report success
//!   after silently writing nothing.
//!
//! Every binary prunes its own old terminal runs on start (see [`start`]), so
//! retention is per-task and never touches a live `running`/`idle` row.

use std::time::Duration;

use chrono::Utc;
use db::{Db, DbConfig, task_runs};

/// Default terminal-run retention (days) when a binary doesn't override it.
pub const DEFAULT_KEEP_DAYS: u64 = 30;

/// Upper bound on the connect + migrate + start setup shared by the sync
/// recorders (see [`connect_and_start`]). `Db::connect` bounds pool
/// *checkout* but not the initial connect or the migration advisory-lock
/// wait, so without this a black-holed host or a database being migrated by
/// another process could block a sync binary indefinitely.
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// A worker task's observed live state, read from its latest `task_runs` row.
///
/// Produced by [`worker_state`]: `idle` is the gate verdict (idle status **and**
/// a fresh heartbeat), and `description` is a human-readable phrase suitable
/// for a refusal message or a run-detail field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerState {
    /// `true` only when the latest run reports idle with a non-stale heartbeat.
    pub idle: bool,
    /// Human-readable state, e.g. `"idle (3s ago)"`, `"draining (heartbeat 1s ago)"`,
    /// `"idle but heartbeat stale (3600s > 120s)"`, `"never run"`.
    pub description: String,
}

/// Read a worker task's live state and decide whether it is idle.
///
/// Combines [`task_runs::worker_is_idle`] (the verdict) with the latest row's
/// status and heartbeat age (the description), so a caller can both gate on
/// the worker and explain the gate's outcome. A task that has never run reads
/// as not idle.
///
/// # Errors
///
/// Propagates a [`db::DbError`] if either read fails.
pub async fn worker_state(
    db: &Db,
    worker_task: &str,
    max_stale: Duration,
) -> db::Result<WorkerState> {
    // One atomic read: the row and the server-side idle verdict can't straddle
    // a concurrent new run, and the staleness comparison stays skew-free.
    let Some((run, idle)) = task_runs::latest_run_idle(db, worker_task, max_stale).await? else {
        return Ok(WorkerState {
            idle: false,
            description: "never run".to_string(),
        });
    };
    // Display-only age; the verdict above is computed by Postgres.
    let age_secs = (Utc::now() - run.heartbeat_at).num_seconds().max(0);
    let description = match run.status {
        task_runs::TaskRunStatus::Idle if !idle => format!(
            "idle but heartbeat stale ({age_secs}s > {}s)",
            max_stale.as_secs()
        ),
        task_runs::TaskRunStatus::Idle => format!("idle ({age_secs}s ago)"),
        task_runs::TaskRunStatus::Running => format!("draining (heartbeat {age_secs}s ago)"),
        other => format!("last run {other}"),
    };
    Ok(WorkerState { idle, description })
}

/// Seconds in a day, for turning a `--keep-days` value into a [`Duration`].
const SECS_PER_DAY: u64 = 86_400;

/// Start a run for `task` and best-effort prune its old terminal rows.
///
/// The prune is opportunistic: a failure is logged and swallowed so retention
/// can never block the real work. Returns the new run id.
///
/// # Errors
///
/// Propagates a [`db::DbError`] if the `start_run` insert itself fails.
pub async fn start(db: &Db, task: &str, keep_days: u64) -> db::Result<i64> {
    let run_id = task_runs::start_run(db, task).await?;
    let cutoff = Duration::from_secs(keep_days.saturating_mul(SECS_PER_DAY));
    match task_runs::prune_terminal(db, task, cutoff).await {
        Ok(removed) if removed > 0 => {
            tracing::info!(task, removed, "pruned old terminal task_runs");
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(task, %err, "task_runs prune failed; continuing");
        }
    }
    Ok(run_id)
}

/// Finish run `run_id` with `status`, a JSON `detail` summary and an optional
/// error message. Thin pass-through to [`task_runs::finish_run`].
///
/// # Errors
///
/// Propagates a [`db::DbError`] if the update fails (e.g. `detail_json` is
/// not valid JSON for the `jsonb` column).
pub async fn finish(
    db: &Db,
    run_id: i64,
    status: task_runs::TaskRunStatus,
    detail_json: &str,
    error: Option<&str>,
) -> db::Result<()> {
    task_runs::finish_run(db, run_id, status, detail_json, error).await
}

/// Best-effort run recorder for the **synchronous, database-optional** binaries.
///
/// [`begin`](Self::begin)`s` a run on a private current-thread tokio runtime
/// (the `db` crate is async-only) and keeps it alive until
/// [`finish`](Self::finish). If no [`DbConfig`] is supplied or the database is
/// unreachable, the recorder becomes a no-op rather than failing the binary:
/// `psl-extract` must keep working offline. A binary that cannot do its real
/// work without a database wants [`RequiredRecorder`] instead.
///
/// The reason recording is disabled is logged via `tracing`; the sync
/// binaries don't install a subscriber by default, so add `RUST_LOG` (and a
/// subscriber) if you want to see it.
pub struct SyncRecorder {
    /// Kept alive so `finish` can `block_on` the terminal write.
    rt: Option<tokio::runtime::Runtime>,
    db: Option<Db>,
    run_id: Option<i64>,
}

impl SyncRecorder {
    /// Begin a run for `task`, pruning old terminal rows first.
    ///
    /// `config` carries the database connection settings supplied by the
    /// caller (from the CLI's [`DbArgs`](crate::cli::DbArgs)). When it is
    /// `None` — no database configured — the recorder becomes a no-op and
    /// recording is skipped without touching the network.
    ///
    /// Never fails: on any setup error (no runtime, unreachable database, or
    /// setup timeout) it returns a no-op recorder and logs why.
    pub fn begin(task: &str, keep_days: u64, config: Option<DbConfig>) -> Self {
        let Some(config) = config else {
            tracing::info!(task, "task_runs recording disabled: no database configured");
            return Self::noop();
        };
        match connect_and_start(task, keep_days, &config) {
            Ok((rt, db, run_id)) => Self {
                rt: Some(rt),
                db: Some(db),
                run_id: Some(run_id),
            },
            Err(err) => {
                tracing::warn!(task, %err, "task_runs recording disabled: database unavailable");
                Self::noop()
            }
        }
    }

    /// The connected [`Db`], if recording is enabled.
    ///
    /// Lets a synchronous binary reuse the recorder's connection for its own
    /// best-effort writes (e.g. persisting the PSL) instead of opening a second
    /// pool. `None` when recording was disabled at [`begin`](Self::begin).
    pub fn db(&self) -> Option<&Db> {
        self.db.as_ref()
    }

    /// Run `future` on the recorder's runtime, if recording is enabled.
    ///
    /// Returns `None` when recording was disabled (no runtime), so a caller's
    /// best-effort work silently no-ops offline. Must not be called from an async
    /// context (it `block_on`s).
    pub fn block_on<T>(&self, future: impl std::future::Future<Output = T>) -> Option<T> {
        debug_assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "SyncRecorder::block_on must not be called from an async context"
        );
        self.rt.as_ref().map(|rt| rt.block_on(future))
    }

    /// Write the terminal state for the run begun by [`begin`](Self::begin).
    ///
    /// Consumes the recorder (and its runtime) so nothing can be recorded
    /// after the terminal write; like [`block_on`](Self::block_on) it must run
    /// on a thread with no ambient tokio runtime entered. A no-op if
    /// recording was disabled at `begin`. A failed terminal write is logged,
    /// not surfaced — recording must never change the binary's exit status.
    pub fn finish(self, status: task_runs::TaskRunStatus, detail_json: &str, error: Option<&str>) {
        debug_assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "SyncRecorder::finish must not be called from an async context"
        );
        let Self { rt, db, run_id } = self;
        let (Some(rt), Some(db), Some(run_id)) = (rt, db, run_id) else {
            return;
        };
        if let Err(err) = rt.block_on(finish(&db, run_id, status, detail_json, error)) {
            tracing::warn!(%err, "task_runs finish failed");
        }
    }

    /// A recorder that records nothing.
    fn noop() -> Self {
        Self {
            rt: None,
            db: None,
            run_id: None,
        }
    }
}

/// Build the current-thread runtime, connect the pool and open the run row.
///
/// Shared by [`SyncRecorder::begin`] (which degrades to a no-op on error) and
/// [`RequiredRecorder::begin`] (which propagates it), so both share one
/// runtime shape and one setup timeout.
fn connect_and_start(
    task: &str,
    keep_days: u64,
    config: &DbConfig,
) -> db::Result<(tokio::runtime::Runtime, Db, i64)> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| db::DbError::config(format!("cannot build a tokio runtime: {err}")))?;
    let (db, run_id) = rt.block_on(async {
        tokio::time::timeout(SETUP_TIMEOUT, async {
            let db = Db::connect(config).await?;
            let run_id = start(&db, task, keep_days).await?;
            Ok::<(Db, i64), db::DbError>((db, run_id))
        })
        .await
        .map_err(|_| db::DbError::config("task_runs setup timed out"))?
    })?;
    Ok((rt, db, run_id))
}

/// Run recorder for the **synchronous** binaries that *require* a database.
///
/// The mirror image of [`SyncRecorder`]: the same private current-thread
/// runtime and the same best-effort terminal write, but a setup failure is
/// **returned** rather than degraded into a no-op. A binary whose real work
/// is the database itself (the `nro-extended-stats` delegation-table load)
/// must never report success after silently writing nothing.
///
/// Because setup succeeded, every accessor is infallible by type — the caller
/// gets a real [`Db`] and a real `block_on`, with no `Option` to unwrap and
/// no `expect` at the call site.
pub struct RequiredRecorder {
    rt: tokio::runtime::Runtime,
    db: Db,
    run_id: i64,
}

impl RequiredRecorder {
    /// Connect the pool and open the run row for `task` (pruning its old
    /// terminal rows first), keeping the runtime alive for the caller's work.
    ///
    /// # Errors
    ///
    /// Propagates the [`db::DbError`] from building the runtime, connecting
    /// the pool, opening the run row, or exceeding the setup timeout.
    pub fn begin(task: &str, keep_days: u64, config: DbConfig) -> db::Result<Self> {
        let (rt, db, run_id) = connect_and_start(task, keep_days, &config)?;
        Ok(Self { rt, db, run_id })
    }

    /// The connected database handle.
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Run `future` on this recorder's runtime.
    ///
    /// Must be called from a thread with no ambient tokio runtime entered —
    /// the sync binary's `main` thread. The debug assert guards the real
    /// hazard: re-entering this recorder's own runtime from a task it is
    /// already driving panics. The check is deliberately conservative — it
    /// also rejects a `tokio::task::spawn_blocking` thread, which still
    /// carries its *parent* runtime's handle and would in fact work — because
    /// a `Handle` cannot be compared against this runtime's identity. In
    /// release builds tokio's own panic remains the net for the true hazard.
    pub fn block_on<T>(&self, future: impl std::future::Future<Output = T>) -> T {
        debug_assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "RequiredRecorder::block_on must not be called from an async context"
        );
        self.rt.block_on(future)
    }

    /// Write the terminal state for the run begun by [`begin`](Self::begin).
    ///
    /// Consumes the recorder (and its runtime) so nothing can be recorded
    /// after the terminal write. Like [`block_on`](Self::block_on) it needs a
    /// thread with no ambient tokio runtime entered, and carries the same
    /// debug assert so a misuse reports this recorder's message rather than
    /// tokio's generic one. A failed terminal write is logged, not surfaced —
    /// recording must never change the binary's exit status or mask the error
    /// its caller is about to return.
    pub fn finish(self, status: task_runs::TaskRunStatus, detail_json: &str, error: Option<&str>) {
        debug_assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "RequiredRecorder::finish must not be called from an async context"
        );
        let Self { rt, db, run_id } = self;
        if let Err(err) = rt.block_on(finish(&db, run_id, status, detail_json, error)) {
            tracing::warn!(%err, "task_runs finish failed");
        }
    }
}
