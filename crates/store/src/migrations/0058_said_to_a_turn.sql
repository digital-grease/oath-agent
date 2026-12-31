-- What a person says to a turn as it works.
--
--   * `turns.unheard`: how many messages said to the turn its model has not been given yet.
--     Raised in the commit of each `turn.message.received`, which only a turn that runs or
--     waits takes, and lowered in the commit of the `turn.message.heard` that gives them. A
--     turn that has answered ends only while it is 0, so that a message and an ending that meet
--     are put in one order here and nowhere else. 0 for every turn before this migration.
--
-- Numbered 0058, the next 0057. A column is added; no table is rebuilt and no row rewritten.
-- No event payload's schema version moves: both events are new.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text, STRICT tables, no
-- cascades.

ALTER TABLE turns ADD COLUMN unheard INTEGER NOT NULL DEFAULT 0 CHECK (unheard >= 0);
