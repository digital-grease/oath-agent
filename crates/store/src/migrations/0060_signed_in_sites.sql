-- Private data a task read at a site its person is signed in to for their agents.
--
--   * `task_taints` says whose the data was: a private integration's, or a site's of the web. One
--     is recorded for each source a task read, so that what it knows from one place may go back
--     there and what it knows from two is told from it.
--
-- Numbered 0060, the next 0059. `task_taints`, which no table refers to, is rebuilt and keeps
-- every row.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text, STRICT tables, no
-- cascades.

CREATE TABLE task_taints_by_source (
    task_id         TEXT NOT NULL REFERENCES tasks(id),
    kind            TEXT NOT NULL CHECK (kind IN ('PRIVATE_DATA')),
    integration_id  TEXT REFERENCES extensions(id),
    -- A site's name, as its owner registered it: example.com.
    site            TEXT CHECK (site <> ''),
    -- The read it descends from: a call, a resource's read or a delegation to a private remote
    -- agent; absent for a prompt a person invoked.
    operation_id    TEXT REFERENCES operations(id),
    from_task_id    TEXT REFERENCES tasks(id),
    tainted_at      TEXT NOT NULL,
    CHECK ((integration_id IS NULL) <> (site IS NULL)),
    CHECK (from_task_id IS NULL OR from_task_id <> task_id)
) STRICT;

INSERT INTO task_taints_by_source
    (task_id, kind, integration_id, operation_id, from_task_id, tainted_at)
SELECT task_id, kind, integration_id, operation_id, from_task_id, tainted_at
FROM task_taints;

DROP TABLE task_taints;
ALTER TABLE task_taints_by_source RENAME TO task_taints;

CREATE UNIQUE INDEX task_taints_source_idx
    ON task_taints(task_id, kind, ifnull(integration_id, ''), ifnull(site, ''));
CREATE INDEX task_taints_from_idx ON task_taints(from_task_id) WHERE from_task_id IS NOT NULL;
