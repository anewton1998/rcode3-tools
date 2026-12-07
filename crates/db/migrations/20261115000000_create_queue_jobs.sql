-- Creates `job_status` and `queue_jobs`: the generic, topic-partitioned durable
-- job queue (at-least-once delivery, lease-based claiming).
-- Design rationale and index layout: README.md#queue_jobs

-- Lifecycle of a queued job. Mirrors the Rust `queue::JobStatus` enum
-- (`#[sqlx(rename_all = "lowercase")]`), so the variant names here are the
-- canonical wire values.
CREATE TYPE job_status AS ENUM ('pending', 'running', 'done', 'failed');

CREATE TABLE queue_jobs (
    id            bigserial     PRIMARY KEY,
    topic         text          NOT NULL,
    payload       text          NOT NULL,
    partition_key text          NOT NULL DEFAULT '',
    dedup_key     text,
    status        job_status    NOT NULL DEFAULT 'pending',
    attempts      integer       NOT NULL DEFAULT 0,
    locked_until  timestamptz,
    last_error    text,
    created_at    timestamptz   NOT NULL DEFAULT now(),
    updated_at    timestamptz   NOT NULL DEFAULT now()
);

-- Backs the claim scan: filter by (topic, status, availability), order by
-- (partition_key, id) for the round-robin.
CREATE INDEX queue_jobs_claim_idx
    ON queue_jobs (topic, status, locked_until, partition_key, id);

-- Backs the per-partition LATERAL seek (`topic, partition_key ORDER BY id`)
-- restricted to claimable rows, so the inner `LIMIT 1` is an index-only seek.
CREATE INDEX queue_jobs_partition_idx
    ON queue_jobs (topic, partition_key, id)
    WHERE status IN ('pending', 'running');

-- Idempotent enqueue: only enforced when a dedup_key is supplied.
CREATE UNIQUE INDEX queue_jobs_dedup_idx
    ON queue_jobs (topic, dedup_key)
    WHERE dedup_key IS NOT NULL;

-- Backs the `queue-purge` terminal sweep (`status IN ('done','failed') AND
-- updated_at < cutoff`); the claim/partition indexes above cover no terminal
-- rows, so without this every purge batch is a full sequential scan.
CREATE INDEX queue_jobs_terminal_age_idx
    ON queue_jobs (updated_at)
    WHERE status IN ('done', 'failed');
