-- The session lifecycle.
--
-- A session archived keeps the status it was archived from, which an
-- unarchive restores; a forked task names the task it was copied from; a
-- runtime checkpoint holds its root task's state as of its cut; a root agent's
-- question to its person waits in `person_questions`; and a deleted session
-- leaves a tombstone in `session_deletions`, its identity, who deleted it,
-- when and the ledger ranges removed, so `oath doctor` can tell a deletion
-- from corruption. Every added column is nullable and null on every row
-- written before, so no table is rebuilt.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- Present exactly while the session is `ARCHIVED`, and one of the statuses a
-- session may be archived from: not `CREATED`, which has not started, and
-- not `ARCHIVED` itself. No session was archived before this migration, so no
-- row it checks fails.
ALTER TABLE sessions ADD COLUMN archived_from TEXT
    CHECK (archived_from IS NULL OR archived_from IN
               ('ACTIVE', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED'))
    CHECK ((status = 'ARCHIVED') = (archived_from IS NOT NULL));

-- Not `continues_task_id`, which a restart's chain counts along.
ALTER TABLE tasks ADD COLUMN forked_from_task_id TEXT REFERENCES tasks(id);

-- The root task's state at the cut, stored whole as an artifact: the store
-- keeps a task's current state only.
ALTER TABLE runtime_checkpoints ADD COLUMN task_state_artifact TEXT REFERENCES artifacts(id);

-- ------------------------------------------------------------------------------
-- A root agent's question to its person
-- ------------------------------------------------------------------------------

CREATE TABLE person_questions (
    id           TEXT PRIMARY KEY,
    session_id   TEXT NOT NULL REFERENCES sessions(id),
    task_id      TEXT NOT NULL REFERENCES tasks(id),
    agent_id     TEXT NOT NULL REFERENCES agents(id),
    question     TEXT NOT NULL CHECK (length(question) > 0),
    -- The answers offered, which constrain nothing: a JSON array of strings.
    choices      TEXT NOT NULL DEFAULT '[]' CHECK (
                     json_valid(choices) AND json_type(choices) = 'array'),
    status       TEXT NOT NULL CHECK (status IN ('PENDING', 'ANSWERED', 'WITHDRAWN')),
    answer       TEXT,
    answered_by  TEXT REFERENCES principals(id),
    asked_at     TEXT NOT NULL,
    answered_at  TEXT,
    -- The answer, who gave it and when, with `ANSWERED` and only then.
    CHECK ((status = 'ANSWERED') = (answer IS NOT NULL)),
    CHECK ((status = 'ANSWERED') = (answered_by IS NOT NULL)),
    CHECK ((status = 'ANSWERED') = (answered_at IS NOT NULL))
) STRICT;

-- What a snapshot lists, and what a turn's wake finds.
CREATE INDEX person_questions_pending_idx ON person_questions(session_id, status);

-- ------------------------------------------------------------------------------
-- A deleted session's tombstone
-- ------------------------------------------------------------------------------

-- No foreign key: the session's row is gone, and the tombstone is all that
-- stands for it. `removed_ranges` is a JSON array of `{first, last}` ledger
-- positions, never what stood at them.
CREATE TABLE session_deletions (
    session_id      TEXT PRIMARY KEY,
    deleted_by      TEXT NOT NULL REFERENCES principals(id),
    deleted_at      TEXT NOT NULL,
    removed_ranges  TEXT NOT NULL CHECK (
                        json_valid(removed_ranges) AND json_type(removed_ranges) = 'array')
) STRICT;

-- What a deletion leaves to finish after its commit: the content of each
-- artifact it removed, unlinked once no available artifact shares the blob, and
-- the evaluation store's copies of the session, which is another database and
-- cannot share the commit. Written in the deletion's commit, done at once, and
-- done at the next start by a host that stopped first; a row goes when its work
-- is done, so a finished deletion leaves none. `subject` is a blob's storage
-- key, and empty for the evaluation store's work.
CREATE TABLE session_deletion_work (
    session_id  TEXT NOT NULL REFERENCES session_deletions(session_id),
    kind        TEXT NOT NULL CHECK (kind IN ('BLOB', 'EVALUATION')),
    subject     TEXT NOT NULL DEFAULT '',
    CHECK ((kind = 'BLOB') = (subject <> '')),
    PRIMARY KEY (session_id, kind, subject)
) STRICT;
