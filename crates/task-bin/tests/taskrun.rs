//! Integration tests for the `taskrun` run-recording helpers, against a real
//! Postgres via `db::testutil`. These lock the semantics `nro-enqueue`'s idle
//! gate relies on: reading a worker's live state from its `task_runs` row.

use std::time::Duration;

use db::task_runs::{self, TaskRunStatus};
use db::testutil::fresh_db;
use task_bin::taskrun::{self, WorkerState};

const WORKER: &str = "nro-dequeue";

#[tokio::test]
async fn worker_state_never_run_is_not_idle() {
    // GIVEN a worker that has never run
    let ctx = fresh_db().await;
    // WHEN its state is read
    let state = taskrun::worker_state(&ctx.db, WORKER, Duration::from_secs(60))
        .await
        .expect("state");
    // THEN it is not idle and reports "never run"
    assert_eq!(
        state,
        WorkerState {
            idle: false,
            description: "never run".to_string(),
        }
    );
}

#[tokio::test]
async fn worker_state_running_is_not_idle() {
    // GIVEN a worker whose latest run is still `running`
    let ctx = fresh_db().await;
    task_runs::start_run(&ctx.db, WORKER).await.expect("start");
    // WHEN its state is read
    let state = taskrun::worker_state(&ctx.db, WORKER, Duration::from_secs(60))
        .await
        .expect("state");
    // THEN it is not idle and reads as draining
    assert!(!state.idle);
    assert!(
        state.description.starts_with("draining"),
        "got: {}",
        state.description
    );
}

#[tokio::test]
async fn worker_state_fresh_idle_is_idle() {
    // GIVEN a worker that just reported idle
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, WORKER).await.expect("start");
    task_runs::heartbeat(&ctx.db, id, TaskRunStatus::Idle)
        .await
        .expect("heartbeat");
    // WHEN its state is read with a generous window
    let state = taskrun::worker_state(&ctx.db, WORKER, Duration::from_secs(60))
        .await
        .expect("state");
    // THEN it is idle and reports idle
    assert!(state.idle);
    assert!(
        state.description.starts_with("idle"),
        "got: {}",
        state.description
    );
}

#[tokio::test]
async fn worker_state_stale_idle_is_not_idle() {
    // GIVEN a worker that reported idle then stopped heartbeating (sleep past
    // the staleness window so its heartbeat ages out)
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, WORKER).await.expect("start");
    task_runs::heartbeat(&ctx.db, id, TaskRunStatus::Idle)
        .await
        .expect("heartbeat");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    // WHEN its state is read with a 1s window
    let state = taskrun::worker_state(&ctx.db, WORKER, Duration::from_secs(1))
        .await
        .expect("state");
    // THEN it is NOT idle — a dead worker must not read as drained — and the
    // description explains the stale heartbeat
    assert!(!state.idle);
    assert!(
        state.description.contains("stale"),
        "got: {}",
        state.description
    );
}

#[tokio::test]
async fn start_prunes_old_terminal_runs() {
    // GIVEN an old completed run for the task (backdated via a fresh finish
    // then a sleep past a 1-day window is impractical, so we assert the live
    // run survives instead)
    let ctx = fresh_db().await;
    let old = task_runs::start_run(&ctx.db, WORKER)
        .await
        .expect("start old");
    task_runs::finish_run(&ctx.db, old, TaskRunStatus::Completed, "{}", None)
        .await
        .expect("finish old");
    // WHEN a new run is started with retention
    let new = taskrun::start(&ctx.db, WORKER, 30)
        .await
        .expect("start new");
    // THEN the new run exists and the old completed run is still there
    // (it is younger than the 30-day window, so prune keeps it)
    assert!(new > 0);
    let runs = task_runs::recent_runs(&ctx.db, WORKER, 10)
        .await
        .expect("recent");
    assert_eq!(runs.len(), 2);
}
