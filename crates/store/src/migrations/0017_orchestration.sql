-- Write-isolated agents and orchestration: a change set's pinned revision and
-- excluded paths, verifiers' verdicts, and messages between a parent and its
-- children.
--
-- Settled s of 2026-10-10. Each row commits with the event that records it.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- A change set's revision pinned by its last pass, and the ignored paths left
-- out of it. A change set made before has neither. The status is the one thing
-- besides the revision that changes.
-- ------------------------------------------------------------------------------

ALTER TABLE workspace_changesets ADD COLUMN reviewed_revision TEXT;
ALTER TABLE workspace_changesets ADD COLUMN excluded_paths TEXT NOT NULL DEFAULT '[]';

-- ------------------------------------------------------------------------------
-- Every verifier's verdict on a change set: current state, so a change set's
-- verdicts are read here and not by scanning the ledger.
-- ------------------------------------------------------------------------------

CREATE TABLE changeset_verifications (
    id                  TEXT PRIMARY KEY,
    changeset_id        TEXT NOT NULL REFERENCES workspace_changesets(id),
    verifier_agent_id   TEXT NOT NULL REFERENCES agents(id),
    result_id           TEXT NOT NULL UNIQUE REFERENCES agent_results(id),
    verdict             TEXT NOT NULL CHECK (verdict IN ('PASS', 'FAIL')),
    target_revision     TEXT NOT NULL,
    created_at          TEXT NOT NULL
) STRICT;

CREATE INDEX changeset_verifications_changeset_idx
    ON changeset_verifications(changeset_id, created_at);

-- ------------------------------------------------------------------------------
-- Messages between a parent and one of its own children, keyed by recipient. The
-- body is at most 4,000 bytes and is held inline, as its event carries it.
-- ------------------------------------------------------------------------------

CREATE TABLE agent_messages (
    id                  TEXT PRIMARY KEY,
    from_agent_id       TEXT NOT NULL REFERENCES agents(id),
    to_agent_id         TEXT NOT NULL REFERENCES agents(id),
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    type                TEXT NOT NULL CHECK (type IN
                            ('QUESTION', 'ANSWER', 'EVIDENCE_REQUEST', 'EVIDENCE_RESPONSE',
                             'STATUS', 'BLOCKED', 'COORDINATION')),
    body                TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) BETWEEN 1 AND 4000),
    refs                TEXT NOT NULL DEFAULT '[]',
    in_reply_to         TEXT REFERENCES agent_messages(id),
    priority            TEXT NOT NULL CHECK (priority IN ('LOW', 'NORMAL', 'HIGH')),
    read_at             TEXT,
    created_at          TEXT NOT NULL,
    CHECK (from_agent_id != to_agent_id),
    -- An answer names the question it answers, and only an answer does.
    CHECK ((type = 'ANSWER') = (in_reply_to IS NOT NULL))
) STRICT;

CREATE INDEX agent_messages_recipient_idx ON agent_messages(to_agent_id, read_at, created_at);
CREATE INDEX agent_messages_reply_idx ON agent_messages(in_reply_to);
