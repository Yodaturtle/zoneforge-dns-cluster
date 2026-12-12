-- 0010_health_history
--
-- A basic history of the checks, so that statements can be made about the
-- course over time and not only about the moment.
--
-- Deliberately flat and without aggregate tables: with one node checked every
-- minute and zones every five minutes, this is a few tens of thousands of
-- rows per week. SQLite handles that easily, and raw data allows any later
-- evaluation nobody has thought of yet.

CREATE TABLE health_samples (
    id           TEXT NOT NULL PRIMARY KEY,
    occurred_at  TEXT NOT NULL,
    -- node or zone.
    kind         TEXT NOT NULL,
    subject_id   TEXT NOT NULL,
    subject_name TEXT NOT NULL DEFAULT '',
    -- 1 if everything was fine at this measuring point.
    ok           INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL DEFAULT '',
    -- Response time of the check in milliseconds, 0 if not measurable.
    latency_ms   INTEGER NOT NULL DEFAULT 0,
    detail       TEXT NOT NULL DEFAULT ''
);

CREATE INDEX health_samples_time ON health_samples (occurred_at);
CREATE INDEX health_samples_subject ON health_samples (kind, subject_id, occurred_at);
