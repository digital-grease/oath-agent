-- How fast a session's calls are served.
--
--   * `sessions.speed`: the speed a person set for the session's calls, with the
--     principal who set it and when, as JSON. NULL where none is set, and each
--     deployment's own `speed` then applies, as it does for every row written
--     before this migration.
--
-- Numbered 0056, the next 0055. A column is added; no table is rebuilt and no row
-- rewritten. No event payload's schema version moves: `session.speed.set` is new.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

ALTER TABLE sessions ADD COLUMN speed TEXT CHECK (speed IS NULL OR json_valid(speed));
