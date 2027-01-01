-- A change of its person's settings that an agent proposed.
--
--   * `setting_proposals`: one row for each, with the settings it is of by their keys and none of
--     their values. What would change, what its person is shown and what undoes it are artifacts.
--     `number` is what the person calls it by, and no other's while it is kept.
--
-- Numbered 0062, the next after 0061. A table is added; none is rebuilt and no row rewritten.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text, STRICT tables, no
-- cascades.

CREATE TABLE setting_proposals (
    id           TEXT PRIMARY KEY,
    number       INTEGER NOT NULL UNIQUE CHECK (number > 0),
    session_id   TEXT NOT NULL REFERENCES sessions(id),
    task_id      TEXT NOT NULL REFERENCES tasks(id),
    agent_id     TEXT NOT NULL REFERENCES agents(id),
    keys         TEXT NOT NULL CHECK (json_valid(keys) AND json_type(keys) = 'array'),
    reach        TEXT NOT NULL CHECK (reach IN ('SESSION', 'FROM_NOW_ON')),
    needs        TEXT NOT NULL CHECK (needs IN ('YES', 'HAND')),
    status       TEXT NOT NULL CHECK (status IN ('WAITING', 'APPLIED', 'UNDONE', 'DISMISSED')),
    change_ref   TEXT NOT NULL REFERENCES artifacts(id),
    shown        TEXT NOT NULL,
    undo_ref     TEXT REFERENCES artifacts(id),
    -- What is being written of it, from before the first file until it is settled.
    begun_ref    TEXT REFERENCES artifacts(id),
    proposed_at  TEXT NOT NULL,
    settled_at   TEXT,
    -- When it was settled, with every status but the first and only then; what undoes it, once it
    -- was applied.
    CHECK ((status = 'WAITING') = (settled_at IS NULL)),
    CHECK ((status IN ('APPLIED', 'UNDONE')) = (undo_ref IS NOT NULL)),
    CHECK (begun_ref IS NULL OR status IN ('WAITING', 'APPLIED'))
) STRICT;

-- What waits, and what a session proposed.
CREATE INDEX setting_proposals_session_idx ON setting_proposals(session_id, status);
CREATE INDEX setting_proposals_status_idx ON setting_proposals(status, proposed_at);
