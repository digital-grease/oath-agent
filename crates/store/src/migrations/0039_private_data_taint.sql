-- Private-data taint (item 22).
--
-- A question the built-in taint rule asked records the taint it was asked
-- for, so the broker lets only an answer given to such a question, once or
-- for its task, answer that rule, and so a person's answer to it can never
-- become one that outlives its task. And a task's taint may name no
-- operation: a prompt a person invoked taints the task its answer enters,
-- and no operation stands for an invocation, the `task.tainted` recording
-- it caused by the person's message instead.
--
-- Its own number rather than an amendment of 0038, whose checksum a
-- development store that applied it has recorded. `task_taints` is rebuilt
-- by SQLite's own procedure, with foreign key enforcement off and checked
-- before the migration commits, keeping every row column for column.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- A question's taint
-- ------------------------------------------------------------------------------

ALTER TABLE approval_requests ADD COLUMN taint TEXT
    CHECK (taint IS NULL OR taint IN ('PRIVATE_DATA'));

-- Answered once, for its task, or denied, never for a session or from now
-- on: an answer that outlived its task would waive the question in a task its
-- person never saw tainted. The approval desk refuses such an answer before it
-- records anything; this holds the table to it.
CREATE TRIGGER approval_requests_taint_answer
BEFORE UPDATE OF resolution ON approval_requests
WHEN NEW.taint IS NOT NULL AND NEW.resolution IN ('ALLOWED_SESSION', 'ALLOWED_POLICY')
BEGIN
    SELECT RAISE(ABORT, 'a question asked for a taint is answered once, for its task, or denied');
END;

-- ------------------------------------------------------------------------------
-- A task's taint (item 22): its read optional
-- ------------------------------------------------------------------------------

CREATE TABLE task_taints_m19 (
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    kind                TEXT NOT NULL CHECK (kind IN ('PRIVATE_DATA')),
    integration_id      TEXT NOT NULL REFERENCES extensions(id),
    -- The read it descends from: a call, a resource's read or a delegation
    -- to a private remote agent; absent for a prompt a person invoked.
    operation_id        TEXT REFERENCES operations(id),
    from_task_id        TEXT REFERENCES tasks(id),
    tainted_at          TEXT NOT NULL,
    PRIMARY KEY (task_id, kind),
    CHECK (from_task_id IS NULL OR from_task_id <> task_id)
) STRICT;

INSERT INTO task_taints_m19
    (task_id, kind, integration_id, operation_id, from_task_id, tainted_at)
SELECT task_id, kind, integration_id, operation_id, from_task_id, tainted_at
FROM task_taints;

DROP TABLE task_taints;
ALTER TABLE task_taints_m19 RENAME TO task_taints;

CREATE INDEX task_taints_from_idx ON task_taints(from_task_id) WHERE from_task_id IS NOT NULL;
