-- 0034_mail_module (down)
--
-- The earlier version reads its SMTP settings from notification_smtp_config,
-- which 0034 left untouched.

DROP TABLE IF EXISTS mail_queue;
DROP TABLE IF EXISTS mail_log;
DROP TABLE IF EXISTS mail_settings;
