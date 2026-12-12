-- 0024_email_notifications
--
-- SMTP configuration is instance-wide. The password is encrypted with the
-- application keyring and is never returned by the API.

CREATE TABLE notification_smtp_config (
    id                  TEXT NOT NULL PRIMARY KEY,
    host                TEXT NOT NULL DEFAULT '',
    port                INTEGER NOT NULL DEFAULT 587,
    tls_mode            TEXT NOT NULL DEFAULT 'starttls',
    username            TEXT NOT NULL DEFAULT '',
    password_ciphertext TEXT NOT NULL DEFAULT '',
    from_email          TEXT NOT NULL DEFAULT '',
    from_name           TEXT NOT NULL DEFAULT 'Zoneforge',
    reply_to            TEXT NOT NULL DEFAULT '',
    updated_at          TEXT NOT NULL,
    updated_by          TEXT NOT NULL DEFAULT '',
    CONSTRAINT notification_smtp_single_row CHECK (id = 'default')
);

CREATE TABLE notification_email_targets (
    id              TEXT NOT NULL PRIMARY KEY,
    name            TEXT NOT NULL,
    recipients_json TEXT NOT NULL DEFAULT '[]',
    events          TEXT NOT NULL DEFAULT '',
    enabled         INTEGER NOT NULL DEFAULT 1,
    last_status     TEXT NOT NULL DEFAULT '',
    last_sent_at    TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE UNIQUE INDEX notification_email_targets_name
    ON notification_email_targets (LOWER(name));
