-- 0007_rollover_async_notifications
--
-- Key rollovers as a state machine, idempotency for retried requests, and
-- outbound notifications.

CREATE TABLE dnssec_rollovers (
    id           TEXT NOT NULL PRIMARY KEY,
    zone_id      TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    -- The state machine exists because a rollover cannot be done in one step:
    -- between publishing a new key and retiring the old one, the parent DS and
    -- every cache in between have to catch up. Skipping the wait breaks
    -- validation for everyone whose resolver still holds the old chain.
    state        TEXT NOT NULL,
    old_key_id   INTEGER NOT NULL DEFAULT 0,
    new_key_id   INTEGER NOT NULL DEFAULT 0,
    new_key_ds   TEXT NOT NULL DEFAULT '',
    -- Set when the state was last advanced, so the interface can say how long
    -- a wait has been running.
    entered_state_at TEXT NOT NULL,
    message      TEXT NOT NULL DEFAULT '',
    started_by   TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    finished_at  TEXT
);

CREATE INDEX dnssec_rollovers_zone ON dnssec_rollovers (zone_id);

CREATE TABLE idempotency_keys (
    -- The key the client supplied, scoped to the endpoint so the same key on a
    -- different route is not treated as a repeat.
    id           TEXT NOT NULL PRIMARY KEY,
    idem_key     TEXT NOT NULL,
    endpoint     TEXT NOT NULL,
    -- Hash of the request body: the same key with different content is a
    -- client bug, not a retry, and must not silently return the old answer.
    request_hash TEXT NOT NULL,
    status_code  INTEGER NOT NULL DEFAULT 0,
    response     TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    completed_at TEXT
);

CREATE UNIQUE INDEX idempotency_keys_unique ON idempotency_keys (idem_key, endpoint);
CREATE INDEX idempotency_keys_created ON idempotency_keys (created_at);

CREATE TABLE notification_targets (
    id          TEXT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'webhook',
    url         TEXT NOT NULL,
    -- Comma separated list of event kinds, empty means everything.
    events      TEXT NOT NULL DEFAULT '',
    -- Optional shared secret, encrypted. Used to sign the payload so the
    -- receiver can tell a real notification from anything else that found the
    -- URL.
    secret_ciphertext TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_status TEXT NOT NULL DEFAULT '',
    last_sent_at TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE UNIQUE INDEX notification_targets_name ON notification_targets (LOWER(name));
