-- Hourly dequeue-rate measurements (one row per UTC hour per RIR).
--
-- `task_runs` only carries a per-run total, written when the run ends — so a
-- multi-day drain collapses to a single number at the end. This table is the
-- time-resolved counterpart: the dequeue worker closes one row per hour and
-- upserts its counters into it, which makes the *effective* drain rate
-- observable while the drain is still running.
--
--   * `bucket`             — start of the UTC hour (`date_trunc('hour', now())`).
--                          Rows are upsert-ADDITIVE on `(bucket, registry)`, so
--                          two worker generations inside one hour sum correctly.
--   * `registry`           — the RIR the row measures (the same `rir_registry`
--                          enum the result and delegation tables use).
--   * counter columns      — deltas for the hour, mirroring the `DequeueStats`
--                          fields that matter for throughput and for telling
--                          "throttled" from "idle": `rdap_status_failed` is the
--                          429/refused evidence, `not_found` the permanent
--                          absences, the `*_failed` four the per-stage split.
--   * `busy_secs`          — seconds of the window the worker spent in
--                          productive rounds. This is the denominator that
--                          matters: `processed / busy_secs * 60` is the true
--                          registry-limited rate, undiluted by idle time.
--   * `idle_secs`          — seconds spent parked in the idle poll. Kept
--                          beside `busy_secs` so `busy + idle == window` is
--                          checkable from the row alone.
--   * `requests_per_min`,
--     `burst`              — the rate the worker had CONFIGURED for that hour.
--                          Stored per row (not read from config at query time)
--                          so a later rate change stays visible in history and
--                          the gap against the actual rate is a two-column read.
--
-- A row with `processed = 0` and a full `idle_secs` means the worker was alive
-- with nothing to do; NO row for an hour means no worker heartbeat ran in that
-- hour. Those are different operational facts, so idle hours are written rather
-- than skipped.
--
-- Retention is the worker's own: each time it closes an hour it deletes its
-- registry's rows older than the configured window (default 7 days — 168 rows
-- per RIR, 840 total). No cron job is needed for this table.
--
-- No `IF NOT EXISTS`: sqlx tracks applied migrations and runs each file once.

CREATE TABLE dequeue_hourly_metrics (
    bucket              timestamptz       NOT NULL,
    registry            rir_registry      NOT NULL,
    processed           bigint            NOT NULL DEFAULT 0,
    saved               bigint            NOT NULL DEFAULT 0,
    not_found           bigint            NOT NULL DEFAULT 0,
    failed              bigint            NOT NULL DEFAULT 0,
    rdap_failed         bigint            NOT NULL DEFAULT 0,
    rdap_status_failed  bigint            NOT NULL DEFAULT 0,
    geofeed_failed      bigint            NOT NULL DEFAULT 0,
    store_failed        bigint            NOT NULL DEFAULT 0,
    geofeeds            bigint            NOT NULL DEFAULT 0,
    busy_secs           double precision  NOT NULL DEFAULT 0,
    idle_secs           double precision  NOT NULL DEFAULT 0,
    requests_per_min    integer,
    burst               integer,
    updated_at          timestamptz       NOT NULL DEFAULT now(),
    PRIMARY KEY (bucket, registry)
);

-- Serves both time-ordered reads on this table: the operator's "last week of
-- this RIR, newest first", and the worker's retention sweep
-- (`WHERE registry = $1 AND bucket < cutoff`). The PK `(bucket, registry)`
-- covers the upsert's exact-row target but can only range-scan the sweep on
-- `bucket` and filter registry, so without this index every prune reads all
-- five registries. It is the only additional index the table needs.
CREATE INDEX dequeue_hourly_metrics_registry_time_idx
    ON dequeue_hourly_metrics (registry, bucket DESC);
