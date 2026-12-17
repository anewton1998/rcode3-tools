-- Creates `dequeue_hourly_metrics`: the dequeue drain rate resolved per UTC hour
-- per RIR, so a multi-day drain is observable while it is still running.
-- Design rationale (additive upserts, busy_secs as the denominator, retention):
-- README.md#dequeue_hourly_metrics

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
    geofeeds_new        bigint            NOT NULL DEFAULT 0,
    geofeeds_changed    bigint            NOT NULL DEFAULT 0,
    geofeeds_cleared    bigint            NOT NULL DEFAULT 0,
    geofeeds_unchanged  bigint            NOT NULL DEFAULT 0,
    -- Non-idle wall clock: `processed / busy_secs * 60` is the rate undiluted by
    -- idle time. `idle_secs` sits beside it so `busy + idle == window` holds.
    busy_secs           double precision  NOT NULL DEFAULT 0,
    idle_secs           double precision  NOT NULL DEFAULT 0,
    -- The rate the worker had CONFIGURED for that hour, stored per row so a later
    -- rate change stays visible in history.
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
