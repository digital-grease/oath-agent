-- Compaction's record, and the optional cap a manifest was compiled.
--
-- Settled in writing s of 2026-10-05. A checkpoint's row commits with
-- `context.checkpoint.created`.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- What compaction leaves in a model's context. Not the second checkpoint table
-- out: `runtime_checkpoints` is what resume starts from, and names one of these
-- by `context_checkpoint_id`.
-- ------------------------------------------------------------------------------

CREATE TABLE context_checkpoints (
    id                          TEXT PRIMARY KEY,
    session_id                  TEXT NOT NULL REFERENCES sessions(id),
    task_id                     TEXT,
    agent_id                    TEXT,
    turn_id                     TEXT,
    sequence                    INTEGER NOT NULL CHECK (sequence >= 1),
    parent_checkpoint_id        TEXT REFERENCES context_checkpoints(id),
    -- A `LedgerCursor`, as two columns.
    covered_through_event_id    TEXT NOT NULL REFERENCES events(id),
    covered_through_global_seq  INTEGER NOT NULL,
    body_artifact_id            TEXT NOT NULL REFERENCES artifacts(id),
    created_at                  TEXT NOT NULL,
    -- The first has no parent, and only the first.
    CHECK ((sequence = 1) = (parent_checkpoint_id IS NULL))
) STRICT;

CREATE UNIQUE INDEX context_checkpoints_sequence_idx
    ON context_checkpoints(session_id, sequence);

-- ------------------------------------------------------------------------------
-- The optional cap. Null for a manifest written.
-- ------------------------------------------------------------------------------

ALTER TABLE context_manifests ADD COLUMN optional_budget INTEGER;
