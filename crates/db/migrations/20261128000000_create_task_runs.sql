-- Creates `task_run_status` and `task_runs`: run history / dashboard rows for the
-- `task-bin` binaries, one row per run of a named task.
-- Design rationale (worker-reported `idle` vs crashed, the jsonb `detail`):
-- README.md#task_runs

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
-- (backs `latest_run` / `worker_is_idle`), and the retention prune's
-- (task, status) prefix. The `finished_at` cutoff is a heap filter, not an
-- index bound — the third column here is heartbeat_at.
CREATE INDEX task_runs_live_idx
    ON task_runs (task, status, heartbeat_at DESC);
