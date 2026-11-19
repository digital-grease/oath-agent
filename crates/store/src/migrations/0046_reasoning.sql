-- A turn's reasoning level.
--
--   * `sessions.reasoning`: the level a person set for the session's
--     turns, with the principal who set it and when, as JSON. NULL where
--     none is set, and the host's default then applies, as it does for
--     every row written before this migration.
--   * `route_decisions.reasoning_asked`: the level a person preferred,
--     where one shaped the decision, which `reasoning_effort` meets exactly
--     or by the nearest level the chosen deployment offers. NULL on every
--     earlier decision, none of which a preference shaped.
--
-- Numbered 0046, the next 0045. Two columns are added; no table is rebuilt and
-- no row rewritten. No event payload's schema version moves:
-- `session.reasoning.set` is new, and `inference.route.selected`'s
-- `reasoning_asked` is an optional member.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

ALTER TABLE sessions ADD COLUMN reasoning TEXT CHECK (reasoning IS NULL OR json_valid(reasoning));

ALTER TABLE route_decisions ADD COLUMN reasoning_asked TEXT CHECK (reasoning_asked IS NULL OR
    reasoning_asked IN ('OFF', 'MINIMAL', 'LOW', 'MEDIUM', 'HIGH', 'XHIGH', 'MAX'));
