-- Run-history / dashboard table for the task-bin task binaries.
--
-- One row per run of a named task ('nro-enqueue', 'nro-dequeue', ...):
--   * `task`          — the binary/task name; the dashboard groups by it.
--   * `status`        — running | idle | completed | failed.
--                     `idle` is a *worker-reported* state: a persistent worker
--                     (nro-dequeue serve mode) flips its live row between
--                     `running` (claimed work) and `idle` (empty round).
--                     One-shot tasks go running -> completed/failed.
--   * `heartbeat_at`  — bumped on every status transition (and each worker
--                     round), so a dead worker is distinguishable from an
--                     idle one: `idle` + stale heartbeat == crashed.
--   * `detail`        — per-task summary counters as jsonb (rows inserted,
--                     records processed, source file, ...). Bound as text
--                     with a `::jsonb` cast by the `task_runs` API, so the
--                     `db` crate needs no serde_json dependency.
--   * `error`         — failure message for terminal `failed` runs.
--
-- No `IF NOT EXISTS`: sqlx tracks applied migrations and runs each file once.

-- Lifecycle of a task run. Mirrors the Rust `task_runs::TaskRunStatus` enum
-- (`#[sqlx(rename_all = "lowercase")]`).
CREATE TYPE task_run_status AS ENUM ('running', 'idle', 'completed', 'failed');

CREATE TABLE task_runs (
    id           bigserial     PRIMARY KEY,
    task         text          NOT NULL,
    status       task_run_status NOT NULL DEFAULT 'running',
    started_at   timestamptz   NOT NULL DEFAULT now(),
    heartbeat_at timestamptz   NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    detail       jsonb         NOT NULL DEFAULT '{}'::jsonb,
    error        text
);

-- Dashboard history: "recent runs of this task, newest first". The `id DESC`
-- tiebreak matches the `ORDER BY started_at DESC, id DESC` used by
-- `latest_run` / `recent_runs` / `latest_run_idle`, so the `LIMIT 1` seek is
-- index-ordered rather than a sort.
CREATE INDEX task_runs_task_time_idx
    ON task_runs (task, started_at DESC, id DESC);

-- Live-state lookup: the latest row for a task in a given status, newest first
-- (backs `latest_run` / `worker_is_idle`), and the retention prune scan over
-- terminal rows by finish time.
CREATE INDEX task_runs_live_idx
    ON task_runs (task, status, heartbeat_at DESC);
