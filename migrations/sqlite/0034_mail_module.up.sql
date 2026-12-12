-- 0034_mail_module
--
-- One mail module for every message the instance sends: settings with an
-- operating mode, three transports, a persistent queue and a log without
-- message content.
--
-- The SMTP settings used so far are taken over unchanged, including the
-- encrypted password (same key context). A configuration that was complete
-- kept sending until now, so it starts in mode "live". The old table stays
-- untouched so an earlier version still finds its values.

CREATE TABLE mail_settings (
    id                              TEXT NOT NULL PRIMARY KEY,
    -- off | simulation | live
    mode                            TEXT NOT NULL DEFAULT 'off',
    -- smtp | m365_app | ms_account
    transport                       TEXT NOT NULL DEFAULT 'smtp',
    from_email                      TEXT NOT NULL DEFAULT '',
    from_name                       TEXT NOT NULL DEFAULT 'Zoneforge',
    reply_to                        TEXT NOT NULL DEFAULT '',

    smtp_host                       TEXT NOT NULL DEFAULT '',
    smtp_port                       INTEGER NOT NULL DEFAULT 587,
    -- starttls | tls | none
    smtp_security                   TEXT NOT NULL DEFAULT 'starttls',
    smtp_auth                       INTEGER NOT NULL DEFAULT 0,
    smtp_username                   TEXT NOT NULL DEFAULT '',
    smtp_password_ciphertext        TEXT NOT NULL DEFAULT '',

    m365_tenant_id                  TEXT NOT NULL DEFAULT '',
    m365_client_id                  TEXT NOT NULL DEFAULT '',
    m365_client_secret_ciphertext   TEXT NOT NULL DEFAULT '',
    m365_secret_expires_on          TEXT NOT NULL DEFAULT '',
    m365_object_id                  TEXT NOT NULL DEFAULT '',

    -- organizations | consumers | common
    msa_account_type                TEXT NOT NULL DEFAULT 'organizations',
    msa_client_id                   TEXT NOT NULL DEFAULT '',
    msa_client_secret_ciphertext    TEXT NOT NULL DEFAULT '',
    msa_secret_expires_on           TEXT NOT NULL DEFAULT '',
    -- graph | smtp
    msa_route                       TEXT NOT NULL DEFAULT 'graph',
    msa_smtp_host                   TEXT NOT NULL DEFAULT '',
    msa_refresh_token_ciphertext    TEXT NOT NULL DEFAULT '',
    msa_account                     TEXT NOT NULL DEFAULT '',
    msa_connected_route             TEXT NOT NULL DEFAULT '',
    msa_connected_at                TEXT NOT NULL DEFAULT '',
    msa_token_refreshed_at          TEXT NOT NULL DEFAULT '',
    msa_token_expired               INTEGER NOT NULL DEFAULT 0,

    log_retention_days              INTEGER NOT NULL DEFAULT 90,

    last_check_at                   TEXT NOT NULL DEFAULT '',
    last_check_ok                   INTEGER NOT NULL DEFAULT 0,
    last_check_message              TEXT NOT NULL DEFAULT '',

    updated_at                      TEXT NOT NULL,
    updated_by                      TEXT NOT NULL DEFAULT '',
    CONSTRAINT mail_settings_single_row CHECK (id = 'default')
);

INSERT INTO mail_settings (id, updated_at) VALUES ('default', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));

UPDATE mail_settings
   SET mode = CASE WHEN old.host <> '' AND old.port > 0 AND old.from_email <> '' THEN 'live' ELSE 'off' END,
       transport = 'smtp',
       from_email = old.from_email,
       from_name = CASE WHEN old.from_name = '' THEN 'Zoneforge' ELSE old.from_name END,
       reply_to = old.reply_to,
       smtp_host = old.host,
       smtp_port = old.port,
       smtp_security = old.tls_mode,
       smtp_auth = CASE WHEN old.username <> '' THEN 1 ELSE 0 END,
       smtp_username = old.username,
       smtp_password_ciphertext = old.password_ciphertext,
       updated_at = old.updated_at,
       updated_by = old.updated_by
  FROM (SELECT * FROM notification_smtp_config WHERE id = 'default') AS old
 WHERE mail_settings.id = 'default';

CREATE TABLE mail_log (
    id                TEXT NOT NULL PRIMARY KEY,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    -- message | check | test
    kind              TEXT NOT NULL DEFAULT 'message',
    trigger_key       TEXT NOT NULL DEFAULT '',
    actor_user_id     TEXT NOT NULL DEFAULT '',
    actor_name        TEXT NOT NULL DEFAULT '',
    from_email        TEXT NOT NULL DEFAULT '',
    from_name         TEXT NOT NULL DEFAULT '',
    to_json           TEXT NOT NULL DEFAULT '[]',
    cc_json           TEXT NOT NULL DEFAULT '[]',
    bcc_json          TEXT NOT NULL DEFAULT '[]',
    reply_to          TEXT NOT NULL DEFAULT '',
    subject           TEXT NOT NULL DEFAULT '',
    message_id        TEXT NOT NULL DEFAULT '',
    transport         TEXT NOT NULL DEFAULT '',
    mode              TEXT NOT NULL DEFAULT '',
    -- sent | simulated | not_sent | pending | failed
    status            TEXT NOT NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    response          TEXT NOT NULL DEFAULT '',
    attachments_json  TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX mail_log_created ON mail_log (created_at);

-- Messages waiting for their first or a further attempt. The rendered
-- message is kept encrypted, because it can contain one-time links, and is
-- removed once the message is sent or finally failed.
CREATE TABLE mail_queue (
    log_id              TEXT NOT NULL PRIMARY KEY REFERENCES mail_log (id) ON DELETE CASCADE,
    next_attempt_at     TEXT NOT NULL,
    message_ciphertext  TEXT NOT NULL,
    recipients_json     TEXT NOT NULL
);

CREATE INDEX mail_queue_due ON mail_queue (next_attempt_at);
