-- 0017_step_up
--
-- Step-up authentication for consequential operations.
--
-- Sensitive operations require a fresh authentication. An open session on an
-- unattended computer must not be enough to delete a zone or download a
-- private key.
--
-- The time is kept on the session, not on the user: someone signed in on two
-- devices has not confirmed on both.

ALTER TABLE sessions ADD COLUMN stepped_up_at TEXT NOT NULL DEFAULT '';
