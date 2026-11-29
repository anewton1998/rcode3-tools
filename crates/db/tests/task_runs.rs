//! Integration tests for the `task_runs` run-history store, against a real
//! Postgres via `db::testutil`. Run with `cargo test -p db --features testutil`.

use std::time::Duration;

use db::task_runs::{self, TaskRunStatus};
use db::testutil::fresh_db;

const TASK: &str = "test-task";

#[tokio::test]
async fn start_run_creates_a_running_row() {
    // GIVEN a fresh database
    let ctx = fresh_db().await;
    // WHEN a run is started
    let id = task_runs::start_run(&ctx.db, TASK).await.expect("start");
    // THEN the latest run is that row, in `running` state, not finished
    let run = task_runs::latest_run(&ctx.db, TASK)
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.id, id);
    assert_eq!(run.task, TASK);
    assert_eq!(run.status, TaskRunStatus::Running);
    assert!(run.finished_at.is_none());
    assert_eq!(run.detail, "{}");
}

#[tokio::test]
async fn heartbeat_flips_status_and_bumps_heartbeat() {
    // GIVEN a running run
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, TASK).await.expect("start");
    // WHEN it heartbeats idle
    task_runs::heartbeat(&ctx.db, id, TaskRunStatus::Idle)
        .await
        .expect("heartbeat");
    // THEN the status is idle and the heartbeat advanced past start time
    let run = task_runs::latest_run(&ctx.db, TASK)
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, TaskRunStatus::Idle);
    assert!(run.heartbeat_at >= run.started_at);
}

#[tokio::test]
async fn finish_run_records_terminal_state_and_detail() {
    // GIVEN a running run
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, TASK).await.expect("start");
    // WHEN it finishes completed with a detail document
    task_runs::finish_run(
        &ctx.db,
        id,
        TaskRunStatus::Completed,
        r#"{"enqueued": 7}"#,
        None,
    )
    .await
    .expect("finish");
    // THEN the row is terminal with the detail preserved as text
    let run = task_runs::latest_run(&ctx.db, TASK)
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, TaskRunStatus::Completed);
    assert!(run.finished_at.is_some());
    assert_eq!(run.detail, r#"{"enqueued": 7}"#);
    assert!(run.error.is_none());
}

#[tokio::test]
async fn heartbeat_after_finish_does_not_resurrect() {
    // GIVEN a run that has already finished
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, TASK).await.expect("start");
    task_runs::finish_run(&ctx.db, id, TaskRunStatus::Completed, "{}", None)
        .await
        .expect("finish");
    // WHEN a late heartbeat tries to flip it back to running
    task_runs::heartbeat(&ctx.db, id, TaskRunStatus::Running)
        .await
        .expect("heartbeat");
    // THEN the terminal state is preserved (the guarded update touched nothing)
    let run = task_runs::latest_run(&ctx.db, TASK)
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, TaskRunStatus::Completed);
    assert!(run.finished_at.is_some());
}

#[tokio::test]
async fn finish_run_records_failure_message() {
    // GIVEN a running run
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, TASK).await.expect("start");
    // WHEN it fails with an error
    task_runs::finish_run(&ctx.db, id, TaskRunStatus::Failed, "{}", Some("boom"))
        .await
        .expect("finish");
    // THEN the row is failed with the message
    let run = task_runs::latest_run(&ctx.db, TASK)
        .await
        .expect("latest")
        .expect("present");
    assert_eq!(run.status, TaskRunStatus::Failed);
    assert_eq!(run.error.as_deref(), Some("boom"));
}

#[tokio::test]
async fn recent_runs_returns_newest_first_with_limit() {
    // GIVEN three runs
    let ctx = fresh_db().await;
    let first = task_runs::start_run(&ctx.db, TASK).await.expect("start 1");
    let second = task_runs::start_run(&ctx.db, TASK).await.expect("start 2");
    let third = task_runs::start_run(&ctx.db, TASK).await.expect("start 3");
    // WHEN the two most recent are requested
    let runs = task_runs::recent_runs(&ctx.db, TASK, 2)
        .await
        .expect("recent");
    // THEN they come back newest-first and the oldest is excluded
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].id, third);
    assert_eq!(runs[1].id, second);
    let _ = first;
}

#[tokio::test]
async fn worker_is_idle_true_for_fresh_idle() {
    // GIVEN a run that just reported idle
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, TASK).await.expect("start");
    task_runs::heartbeat(&ctx.db, id, TaskRunStatus::Idle)
        .await
        .expect("heartbeat");
    // THEN the worker reads as idle within a generous staleness window
    assert!(
        task_runs::worker_is_idle(&ctx.db, TASK, Duration::from_secs(60))
            .await
            .expect("idle check")
    );
}

#[tokio::test]
async fn worker_is_idle_false_when_running() {
    // GIVEN a run still in `running`
    let ctx = fresh_db().await;
    task_runs::start_run(&ctx.db, TASK).await.expect("start");
    // THEN it is not idle
    assert!(
        !task_runs::worker_is_idle(&ctx.db, TASK, Duration::from_secs(60))
            .await
            .expect("idle check")
    );
}

#[tokio::test]
async fn worker_is_idle_false_when_heartbeat_stale() {
    // GIVEN a run that reported idle but then stopped heartbeating (backdate
    // its heartbeat an hour into the past)
    let ctx = fresh_db().await;
    let id = task_runs::start_run(&ctx.db, TASK).await.expect("start");
    task_runs::heartbeat(&ctx.db, id, TaskRunStatus::Idle)
        .await
        .expect("heartbeat");
    sqlx::query("UPDATE task_runs SET heartbeat_at = now() - interval '1 hour' WHERE id = $1")
        .bind(id)
        .execute(ctx.db.pool())
        .await
        .expect("backdate");
    // THEN a 60s staleness window sees it as not idle (crashed, not idle)
    assert!(
        !task_runs::worker_is_idle(&ctx.db, TASK, Duration::from_secs(60))
            .await
            .expect("idle check")
    );
}

#[tokio::test]
async fn worker_is_idle_false_when_never_run() {
    // GIVEN a task with no runs at all
    let ctx = fresh_db().await;
    // THEN it is not idle
    assert!(
        !task_runs::worker_is_idle(&ctx.db, "never-seen", Duration::from_secs(60))
            .await
            .expect("idle check")
    );
}

#[tokio::test]
async fn prune_terminal_removes_only_old_terminal_runs() {
    // GIVEN one old completed run, one old running run and one fresh failed run
    let ctx = fresh_db().await;
    let old_done = task_runs::start_run(&ctx.db, TASK)
        .await
        .expect("start done");
    task_runs::finish_run(&ctx.db, old_done, TaskRunStatus::Completed, "{}", None)
        .await
        .expect("finish");
    let old_running = task_runs::start_run(&ctx.db, TASK)
        .await
        .expect("start running");
    let fresh_failed = task_runs::start_run(&ctx.db, TASK)
        .await
        .expect("start failed");
    task_runs::finish_run(
        &ctx.db,
        fresh_failed,
        TaskRunStatus::Failed,
        "{}",
        Some("x"),
    )
    .await
    .expect("finish");
    // Backdate the two "old" runs' finish/heartbeat an hour; leave the fresh
    // failed run at now().
    sqlx::query("UPDATE task_runs SET finished_at = now() - interval '1 hour' WHERE id = $1")
        .bind(old_done)
        .execute(ctx.db.pool())
        .await
        .expect("backdate done");
    sqlx::query("UPDATE task_runs SET heartbeat_at = now() - interval '1 hour' WHERE id = $1")
        .bind(old_running)
        .execute(ctx.db.pool())
        .await
        .expect("backdate running");

    // WHEN pruning terminal runs older than one minute
    let removed = task_runs::prune_terminal(&ctx.db, TASK, Duration::from_secs(60))
        .await
        .expect("prune");

    // THEN only the old completed run is gone; the live running row and the
    // fresh failed row both survive
    assert_eq!(removed, 1);
    let remaining = task_runs::recent_runs(&ctx.db, TASK, 10)
        .await
        .expect("recent");
    let ids: Vec<i64> = remaining.iter().map(|r| r.id).collect();
    assert!(!ids.contains(&old_done));
    assert!(ids.contains(&old_running));
    assert!(ids.contains(&fresh_failed));
}
