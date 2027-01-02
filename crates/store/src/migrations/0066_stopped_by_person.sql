-- Who stopped a program an agent kept running.
--
--   * `processes.by_person`: 1 where the person whose session it is stopped it, which is no fault of its and which
--     its agent is told, after a restart too. 0 for every other, and for every row written before this migration.
--
-- Numbered 0066, the next after 0065. A column is added; no table is rebuilt and no row rewritten.

ALTER TABLE processes ADD COLUMN by_person INTEGER NOT NULL DEFAULT 0
    CHECK (by_person IN (0, 1) AND (by_person = 0 OR ended_at IS NOT NULL));
