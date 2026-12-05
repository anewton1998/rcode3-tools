//! Integration tests for the generic queue, against a real Postgres via
//! `db::testutil`. Run with `cargo test -p db --features testutil`.

use std::time::Duration;

use db::queue::{self, EnqueueSummary, JobOutcome, JobStatus};
use db::testutil::fresh_db;

const TOPIC: &str = "test-topic";

#[tokio::test]
async fn enqueue_then_claim_returns_the_job() {
    // GIVEN a freshly enqueued job
    let ctx = fresh_db().await;
    let id = queue::enqueue(&ctx.db, TOPIC, "payload-1", "p1", Some("dedup-1"))
        .await
        .expect("enqueue")
        .expect("inserted");
    // WHEN it is claimed
    let jobs = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim");
    // THEN the same job comes back, now running
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].id, id);
    assert_eq!(jobs[0].payload, "payload-1");
    assert_eq!(jobs[0].attempts, 1);
    assert!(jobs[0].locked_until.is_some());
}

#[tokio::test]
async fn enqueue_batch_reports_inserted_and_deduped() {
    // GIVEN a batch with a duplicate dedup key inside it
    let ctx = fresh_db().await;
    let items = [
        queue::QueueItem {
            payload: "a",
            partition_key: "p",
            dedup_key: Some("k1"),
        },
        queue::QueueItem {
            payload: "b",
            partition_key: "p",
            dedup_key: Some("k2"),
        },
        queue::QueueItem {
            payload: "a-dup",
            partition_key: "p",
            dedup_key: Some("k1"),
        },
    ];
    // WHEN the batch is inserted
    let summary = queue::enqueue_batch(&ctx.db, TOPIC, &items)
        .await
        .expect("batch");
    // THEN the duplicate is dropped and the unique key holds
    assert_eq!(
        summary,
        EnqueueSummary {
            inserted: 2,
            deduped: 1
        }
    );
}

#[tokio::test]
async fn re_enqueue_same_dedup_key_is_a_noop() {
    // GIVEN a job already enqueued under a dedup key
    let ctx = fresh_db().await;
    queue::enqueue(&ctx.db, TOPIC, "first", "p", Some("same"))
        .await
        .expect("first insert");
    // WHEN the same dedup key is enqueued again
    let second = queue::enqueue(&ctx.db, TOPIC, "second", "p", Some("same"))
        .await
        .expect("second attempt");
    // THEN nothing is inserted
    assert!(second.is_none());
    let counts = queue::count_by_status(&ctx.db, TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&queue::JobStatus::Pending), Some(&1));
}

#[tokio::test]
async fn claim_interleaves_one_per_partition() {
    // GIVEN two partitions each with two jobs
    let ctx = fresh_db().await;
    for p in ["alpha", "beta"] {
        queue::enqueue(&ctx.db, TOPIC, &format!("{p}-1"), p, None)
            .await
            .expect("enqueue 1");
        queue::enqueue(&ctx.db, TOPIC, &format!("{p}-2"), p, None)
            .await
            .expect("enqueue 2");
    }
    // WHEN one round of claiming happens
    let round1 = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim round 1");
    // THEN it yields exactly one job per partition
    let parts: Vec<&str> = round1.iter().map(|j| j.partition_key.as_str()).collect();
    assert_eq!(parts, vec!["alpha", "beta"]);
    // AND a second round yields the remaining one per partition
    let round2 = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim round 2");
    assert_eq!(round2.len(), 2);
    // AND a third round finds nothing
    let round3 = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim round 3");
    assert!(round3.is_empty());
}

#[tokio::test]
async fn expired_lease_is_reclaimable() {
    // GIVEN a job claimed with a short lease
    let ctx = fresh_db().await;
    queue::enqueue(&ctx.db, TOPIC, "job", "p", None)
        .await
        .expect("enqueue");
    let first =
        queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_millis(200), None)
            .await
            .expect("first claim");
    assert_eq!(first.len(), 1);
    // WHEN we claim again while the lease is still held
    let during = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim during lease");
    // THEN nothing is available
    assert!(during.is_empty());
    // AND after the lease lapses (simulating a crashed worker)
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim after lease");
    // THEN the job is reclaimable with a bumped attempt count
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].attempts, 2);
}

#[tokio::test]
async fn mark_failed_requeues_until_max_then_fails() {
    // GIVEN a job claimed once
    let ctx = fresh_db().await;
    queue::enqueue(&ctx.db, TOPIC, "job", "p", None)
        .await
        .expect("enqueue");
    let claimed = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim");
    let id = claimed[0].id;
    // WHEN it fails with max_attempts = 2 (attempts now 1 < 2)
    let outcome = queue::mark_failed(&ctx.db, id, 2, Duration::from_millis(200), "boom 1")
        .await
        .expect("mark_failed 1");
    // THEN it is requeued, not terminal
    assert_eq!(outcome, JobOutcome::Requeued);
    // AND after the backoff it is re-claimed (attempts now 2)
    tokio::time::sleep(Duration::from_millis(300)).await;
    let again = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("re-claim");
    assert_eq!(again[0].attempts, 2);
    // AND failing again hits the max and goes terminal
    let outcome2 = queue::mark_failed(&ctx.db, id, 2, Duration::from_millis(200), "boom 2")
        .await
        .expect("mark_failed 2");
    assert_eq!(outcome2, JobOutcome::Failed);
    let counts = queue::count_by_status(&ctx.db, TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&queue::JobStatus::Failed), Some(&1));
}

#[tokio::test]
async fn release_returns_running_jobs_to_pending() {
    // GIVEN two claimed jobs in two distinct partitions
    let ctx = fresh_db().await;
    for i in 0..2 {
        queue::enqueue(&ctx.db, TOPIC, &format!("job-{i}"), &format!("p{i}"), None)
            .await
            .expect("enqueue");
    }
    let claimed = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim");
    let ids: Vec<i64> = claimed.iter().map(|j| j.id).collect();
    // WHEN they are released
    let released = queue::release(&ctx.db, &ids).await.expect("release");
    // THEN both go back to pending and are claimable again
    assert_eq!(released, 2);
    let counts = queue::count_by_status(&ctx.db, TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&queue::JobStatus::Pending), Some(&2));
}

#[tokio::test]
async fn peek_does_not_change_status() {
    // GIVEN a pending job
    let ctx = fresh_db().await;
    queue::enqueue(&ctx.db, TOPIC, "job", "p", None)
        .await
        .expect("enqueue");
    // WHEN it is peeked
    let peeked = queue::peek_one_per_partition(&ctx.db, TOPIC, 10)
        .await
        .expect("peek");
    // THEN the row is visible but still pending (not locked)
    assert_eq!(peeked.len(), 1);
    assert_eq!(peeked[0].attempts, 0);
    let counts = queue::count_by_status(&ctx.db, TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&queue::JobStatus::Pending), Some(&1));
    assert_eq!(counts.get(&queue::JobStatus::Running), None);
}

#[tokio::test]
async fn release_restores_attempts() {
    // GIVEN a job that has been claimed once (attempts = 1)
    let ctx = fresh_db().await;
    let id = queue::enqueue(&ctx.db, TOPIC, "job", "p", None)
        .await
        .expect("enqueue")
        .expect("inserted");
    let claimed = queue::claim_one_per_partition(&ctx.db, TOPIC, 10, Duration::from_secs(30), None)
        .await
        .expect("claim");
    assert_eq!(claimed[0].attempts, 1);
    // WHEN it is released without being processed
    queue::release(&ctx.db, &[id]).await.expect("release");
    // THEN the attempt it never really used is given back
    let peeked = queue::peek_one_per_partition(&ctx.db, TOPIC, 10)
        .await
        .expect("peek");
    assert_eq!(peeked[0].attempts, 0);
}

#[tokio::test]
async fn rotating_cursor_prevents_starvation_with_small_limit() {
    // GIVEN three busy partitions and a claim limit of one
    let ctx = fresh_db().await;
    for p in ["a", "b", "c"] {
        for i in 0..2 {
            queue::enqueue(&ctx.db, TOPIC, &format!("{p}-{i}"), p, None)
                .await
                .expect("enqueue");
        }
    }
    // WHEN we claim one per round, advancing the rotating cursor each time
    let mut served = std::collections::HashSet::new();
    let mut start_after: Option<String> = None;
    for _ in 0..3 {
        let jobs = queue::claim_one_per_partition(
            &ctx.db,
            TOPIC,
            1,
            Duration::from_secs(30),
            start_after.as_deref(),
        )
        .await
        .expect("claim");
        assert_eq!(jobs.len(), 1, "each round claims exactly one");
        served.insert(jobs[0].partition_key.clone());
        start_after = jobs.last().map(|j| j.partition_key.clone());
    }
    // THEN every partition got served despite the limit being below the partition
    // count (without the rotating cursor, only "a" would ever be claimed).
    let expected: std::collections::HashSet<String> =
        ["a", "b", "c"].iter().map(|s| (*s).to_string()).collect();
    assert_eq!(served, expected);
}

// --- terminal purge (count_terminal / purge_terminal) --------------------

/// Insert a row directly with a chosen status and an `updated_at` back-dated
/// by `age_days`, bypassing the lifecycle functions so the test controls
/// the terminal age precisely. Returns the new id.
async fn insert_aged_job(db: &db::Db, topic: &str, status: JobStatus, age_days: i32) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO queue_jobs (topic, payload, partition_key, status, updated_at)
         VALUES ($1, $2, 'p', $3, now() - make_interval(days => $4))
         RETURNING id",
    )
    .bind(topic)
    .bind(format!("{status}-{age_days}d"))
    .bind(status)
    .bind(age_days)
    .fetch_one(db.pool())
    .await
    .expect("insert aged job")
}

/// Total rows in `topic` regardless of status.
async fn total_rows(db: &db::Db, topic: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM queue_jobs WHERE topic = $1")
        .bind(topic)
        .fetch_one(db.pool())
        .await
        .expect("count rows")
}

/// Seven days, the retention window used across these purge tests.
fn seven_days() -> Duration {
    Duration::from_secs(7 * 86_400)
}

#[tokio::test]
async fn count_terminal_counts_only_old_terminal_rows() {
    // GIVEN old done + failed rows, a recent done row, and active rows
    let ctx = fresh_db().await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Done, 10).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Failed, 10).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Done, 1).await; // too recent to count
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Pending, 10).await; // active
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Running, 10).await; // active
    // WHEN counting terminal rows older than 7 days
    let n = queue::count_terminal(&ctx.db, seven_days(), None)
        .await
        .expect("count_terminal");
    // THEN only the two old terminal rows match
    assert_eq!(n, 2);
}

#[tokio::test]
async fn purge_terminal_removes_only_old_terminal_rows() {
    // GIVEN the same mix of old-terminal, recent-terminal and active rows
    let ctx = fresh_db().await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Done, 10).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Failed, 10).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Done, 1).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Pending, 10).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Running, 10).await;
    // WHEN purging terminal rows older than 7 days
    let removed = queue::purge_terminal(&ctx.db, seven_days(), 100, None)
        .await
        .expect("purge_terminal");
    // THEN the two old terminal rows are gone
    assert_eq!(removed, 2);
    // AND the recent terminal + both active rows remain
    assert_eq!(total_rows(&ctx.db, TOPIC).await, 3);
    let counts = queue::count_by_status(&ctx.db, TOPIC)
        .await
        .expect("counts");
    assert_eq!(counts.get(&queue::JobStatus::Done), Some(&1));
    assert_eq!(counts.get(&queue::JobStatus::Pending), Some(&1));
    assert_eq!(counts.get(&queue::JobStatus::Running), Some(&1));
    assert_eq!(counts.get(&queue::JobStatus::Failed), None);
}

#[tokio::test]
async fn purge_terminal_respects_topic_filter() {
    // GIVEN old terminal rows in two topics
    let ctx = fresh_db().await;
    insert_aged_job(&ctx.db, "topic-a", JobStatus::Done, 10).await;
    insert_aged_job(&ctx.db, "topic-a", JobStatus::Failed, 10).await;
    insert_aged_job(&ctx.db, "topic-b", JobStatus::Done, 10).await;
    // WHEN purging only topic-a
    let removed = queue::purge_terminal(&ctx.db, seven_days(), 100, Some("topic-a"))
        .await
        .expect("purge topic-a");
    // THEN only topic-a's two rows go; topic-b is untouched
    assert_eq!(removed, 2);
    assert_eq!(total_rows(&ctx.db, "topic-a").await, 0);
    assert_eq!(total_rows(&ctx.db, "topic-b").await, 1);
}

#[tokio::test]
async fn purge_terminal_batches_through_a_large_backlog() {
    // GIVEN more old terminal rows than one batch
    let ctx = fresh_db().await;
    for _ in 0..10 {
        insert_aged_job(&ctx.db, TOPIC, JobStatus::Done, 30).await;
    }
    // WHEN purging with a small batch size
    let removed = queue::purge_terminal(&ctx.db, seven_days(), 3, None)
        .await
        .expect("purge batched");
    // THEN the loop drains the whole backlog
    assert_eq!(removed, 10);
    assert_eq!(total_rows(&ctx.db, TOPIC).await, 0);
}

#[tokio::test]
async fn count_terminal_matches_what_purge_removes() {
    // GIVEN a fixed mix of terminal and active rows
    let ctx = fresh_db().await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Done, 20).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Failed, 20).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Pending, 20).await;
    // WHEN we count (dry-run) then purge
    let counted = queue::count_terminal(&ctx.db, seven_days(), None)
        .await
        .expect("count");
    let removed = queue::purge_terminal(&ctx.db, seven_days(), 100, None)
        .await
        .expect("purge");
    // THEN the dry-run count equals the deleted count
    assert_eq!(counted, removed);
    assert_eq!(counted, 2);
}

#[tokio::test]
async fn purge_terminal_leaves_active_rows_even_when_ancient() {
    // GIVEN only active rows, however old
    let ctx = fresh_db().await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Pending, 365).await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Running, 365).await;
    // WHEN purging with a tiny window
    let removed = queue::purge_terminal(&ctx.db, Duration::from_secs(1), 100, None)
        .await
        .expect("purge");
    // THEN nothing active is removed
    assert_eq!(removed, 0);
    assert_eq!(total_rows(&ctx.db, TOPIC).await, 2);
}

#[tokio::test]
async fn count_terminal_respects_topic_filter() {
    // GIVEN old terminal rows in two topics
    let ctx = fresh_db().await;
    insert_aged_job(&ctx.db, "topic-a", JobStatus::Done, 10).await;
    insert_aged_job(&ctx.db, "topic-b", JobStatus::Failed, 10).await;
    // WHEN counting only topic-a
    let n = queue::count_terminal(&ctx.db, seven_days(), Some("topic-a"))
        .await
        .expect("count topic-a");
    // THEN only topic-a's terminal row is counted
    assert_eq!(n, 1);
    // AND counting all topics sees both
    let all = queue::count_terminal(&ctx.db, seven_days(), None)
        .await
        .expect("count all");
    assert_eq!(all, 2);
}

#[tokio::test]
async fn count_terminal_is_zero_on_an_empty_table() {
    // GIVEN no rows at all
    let ctx = fresh_db().await;
    // WHEN counting terminal rows
    let n = queue::count_terminal(&ctx.db, seven_days(), None)
        .await
        .expect("count empty");
    // THEN nothing is reported
    assert_eq!(n, 0);
}

#[tokio::test]
async fn purge_terminal_rejects_a_zero_batch_size() {
    // GIVEN old terminal rows that would otherwise be purged
    let ctx = fresh_db().await;
    insert_aged_job(&ctx.db, TOPIC, JobStatus::Done, 10).await;
    // WHEN purging with a zero batch size
    let err = queue::purge_terminal(&ctx.db, seven_days(), 0, None)
        .await
        .expect_err("zero batch size must be rejected, not a silent no-op");
    // THEN it is a config error and nothing was deleted
    assert!(err.to_string().contains("batch_size must be >= 1"));
    assert_eq!(total_rows(&ctx.db, TOPIC).await, 1);
}
