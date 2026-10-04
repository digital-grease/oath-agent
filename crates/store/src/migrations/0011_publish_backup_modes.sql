-- ------------------------------------------------------------------------------
-- A publish backup keeps the permission bits of the file it saved, so a rollback
-- restores a file as it was and not only its content. NULL for a file the change
-- set adds, which had nothing to keep, and on a journal written before this
-- migration, whose rollback restores content with the default permissions as it
-- did then.
-- ------------------------------------------------------------------------------

ALTER TABLE publish_journal_backups ADD COLUMN mode INTEGER
    CHECK (mode IS NULL OR (mode >= 0 AND mode <= 4095));
