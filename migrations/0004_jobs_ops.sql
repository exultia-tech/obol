-- 0004_jobs_ops.sql
-- SKIP LOCKED async job queue, scheduled task metadata without 1-error permanent latches,
-- redacted error logs with TTL, and configurable privacy retention policies.

CREATE TABLE pg_jobs (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_type            text NOT NULL,
    payload             jsonb NOT NULL DEFAULT '{}'::jsonb,
    status              text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'dead_letter')),
    priority            smallint NOT NULL DEFAULT 0,
    attempts            integer NOT NULL DEFAULT 0,
    max_attempts        integer NOT NULL DEFAULT 5,
    run_after           timestamptz NOT NULL DEFAULT now(),
    locked_by           text,
    locked_at           timestamptz,
    last_error          text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    finished_at         timestamptz
);
CREATE INDEX idx_pg_jobs_claim ON pg_jobs(priority DESC, run_after ASC) WHERE status = 'queued';

CREATE TABLE task_schedules (
    name                text PRIMARY KEY,
    description         text NOT NULL,
    interval_seconds    integer NOT NULL CHECK (interval_seconds > 0),
    enabled             boolean NOT NULL DEFAULT true,
    consecutive_errors  integer NOT NULL DEFAULT 0,
    max_consecutive_err integer NOT NULL DEFAULT 5,
    last_started_at     timestamptz,
    last_finished_at    timestamptz,
    next_run_at         timestamptz NOT NULL DEFAULT now()
);

INSERT INTO task_schedules (name, description, interval_seconds) VALUES
    ('flush_tracker_stats',  'Flush peer/snatch/ratio deltas from tracker memory to PG', 10),
    ('bonus_accrual',        'Accrue seeding bonus points (Obols)', 3600),
    ('ratio_watch_check',    'Enforce or clear ratio watch windows', 900),
    ('reap_unseeded',        'Notify and purge unseeded torrents past grace period', 3600),
    ('purge_expired_pii',    'Delete IP history, sessions, and error logs past retention TTL', 3600)
ON CONFLICT (name) DO NOTHING;

CREATE TABLE task_history (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_name           text NOT NULL REFERENCES task_schedules(name) ON DELETE CASCADE,
    status              text NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    items_processed     integer NOT NULL DEFAULT 0,
    duration_ms         integer NOT NULL DEFAULT 0,
    error_message       text,
    started_at          timestamptz NOT NULL DEFAULT now(),
    finished_at         timestamptz
);

CREATE TABLE error_logs (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    digest              bytea NOT NULL UNIQUE,
    method              text NOT NULL,
    route_path          text NOT NULL,
    status_code         smallint NOT NULL,
    message             text NOT NULL,
    -- Sensitive fields (passwords, tokens, cookies, passkeys) MUST be stripped before insert.
    redacted_meta       jsonb NOT NULL DEFAULT '{}'::jsonb,
    occurrence_count    integer NOT NULL DEFAULT 1,
    first_seen_at       timestamptz NOT NULL DEFAULT now(),
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL DEFAULT (now() + interval '30 days')
);

CREATE TABLE retention_policies (
    table_name          text PRIMARY KEY,
    ttl_days            integer NOT NULL CHECK (ttl_days > 0),
    enabled             boolean NOT NULL DEFAULT true,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

INSERT INTO retention_policies (table_name, ttl_days) VALUES
    ('ip_history',    90),
    ('user_sessions', 30),
    ('error_logs',    30),
    ('pg_jobs',       14)
ON CONFLICT (table_name) DO NOTHING;
