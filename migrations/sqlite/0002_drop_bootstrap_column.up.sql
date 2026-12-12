-- 0002_drop_bootstrap_column
--
-- The bootstrap secret mechanism was removed: the first-run setup is protected
-- by being possible exactly once, not by a shared secret. The column that
-- recorded when the secret was consumed has no meaning any more.
--
-- 0001 is not edited for this. A migration that has already been applied
-- somewhere stays as it is, otherwise two installations end up with the same
-- version number and different schemas.

ALTER TABLE instance DROP COLUMN bootstrap_consumed_at;
