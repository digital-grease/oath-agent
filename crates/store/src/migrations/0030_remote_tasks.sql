-- Tasks delegated to remote agents.
--
-- A remote task is recorded before its send leaves the host, with the local
-- task carrying its contract and the operation that sends it. What the
-- remote agent names it, and the context it places it in, arrive with the
-- answer to the send; a send not taken, one whose answer was lost and one
-- answered with a message never have them. `state` is what the remote agent
-- last reported, absent until it reports one, and `ending` how the host
-- recorded its end, present exactly when `ended_at` is.
--
-- A remote task's result is an agent result, and a remote task's question
-- and the answer to it are agent messages, each naming the remote task in
-- place of a child, with the agent that delegated it at the other end.
-- `agent_results` and `agent_messages` are rebuilt by SQLite's own
-- procedure, with foreign key enforcement off and checked before the
-- migration commits, since their checks change.

CREATE TABLE remote_tasks (
    id                     TEXT PRIMARY KEY,
    integration_id         TEXT NOT NULL REFERENCES integrations(extension_id),
    task_id                TEXT NOT NULL UNIQUE REFERENCES tasks(id),
    operation_id           TEXT NOT NULL UNIQUE REFERENCES operations(id),
    requested_by_agent_id  TEXT NOT NULL REFERENCES agents(id),
    session_id             TEXT NOT NULL REFERENCES sessions(id),
    remote_id              TEXT CHECK (remote_id IS NULL
                                       OR length(CAST(remote_id AS BLOB)) BETWEEN 1 AND 256),
    context_id             TEXT CHECK (context_id IS NULL
                                       OR length(CAST(context_id AS BLOB)) BETWEEN 1 AND 256),
    state                  TEXT CHECK (state IS NULL OR state IN
                               ('SUBMITTED', 'WORKING', 'INPUT_REQUIRED', 'AUTH_REQUIRED',
                                'COMPLETED', 'FAILED', 'CANCELED', 'REJECTED')),
    ending                 TEXT CHECK (ending IS NULL OR ending IN
                               ('FINISHED', 'REPLIED', 'NEEDS_AUTHENTICATION', 'OUT_OF_TIME',
                                'CANCELLED', 'UNANSWERED', 'LOST', 'NOT_TAKEN', 'UNKNOWN')),
    created_at             TEXT NOT NULL,
    updated_at             TEXT NOT NULL,
    ended_at               TEXT,
    -- A context is known only with the remote agent's task, and a task the
    -- remote agent took has the state it reported, and only one it took.
    CHECK (context_id IS NULL OR remote_id IS NOT NULL),
    CHECK ((remote_id IS NULL) = (state IS NULL)),
    -- One that ended says how, and only one that ended.
    CHECK ((ending IS NULL) = (ended_at IS NULL)),
    -- A state that ends it has ended it.
    CHECK (ending IS NOT NULL
           OR state IS NULL
           OR state NOT IN ('COMPLETED', 'FAILED', 'CANCELED', 'REJECTED')),
    -- One ended as a task has the remote agent's identity for it, and one
    -- never taken as a task has none.
    CHECK (ending IS NULL
           OR (ending IN ('REPLIED', 'NOT_TAKEN', 'UNKNOWN')) = (remote_id IS NULL)),
    CHECK (ending IS NOT 'FINISHED'
           OR state IN ('COMPLETED', 'FAILED', 'CANCELED', 'REJECTED'))
) STRICT;

CREATE INDEX remote_tasks_session_idx ON remote_tasks(session_id, ended_at);
CREATE INDEX remote_tasks_open_idx ON remote_tasks(ended_at, remote_id);

CREATE TABLE agent_results_m13 (
    id                  TEXT PRIMARY KEY,
    agent_id            TEXT UNIQUE REFERENCES agents(id),
    remote_task_id      TEXT UNIQUE REFERENCES remote_tasks(id),
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    status              TEXT NOT NULL CHECK (status IN ('COMPLETED', 'FAILED', 'CANCELLED', 'LOST')),
    authority           TEXT NOT NULL CHECK (authority IN
                            ('SUBAGENT_INFERENCE', 'EXTERNAL_AGENT_ASSERTION')),
    summary             TEXT NOT NULL,
    evidence            TEXT NOT NULL DEFAULT '[]',
    artifacts           TEXT NOT NULL DEFAULT '[]',
    changesets          TEXT NOT NULL DEFAULT '[]',
    unresolved          TEXT NOT NULL DEFAULT '[]',
    memory_proposals    TEXT NOT NULL DEFAULT '[]',
    usage               TEXT NOT NULL,
    artifact_id         TEXT NOT NULL REFERENCES artifacts(id),
    created_at          TEXT NOT NULL,
    -- A child's or a remote task's, exactly one, and its authority its
    -- source's: a child's inference, a remote agent's assertion.
    CHECK ((agent_id IS NULL) != (remote_task_id IS NULL)),
    CHECK ((remote_task_id IS NULL) = (authority = 'SUBAGENT_INFERENCE'))
) STRICT;

INSERT INTO agent_results_m13
    (id, agent_id, remote_task_id, task_id, status, authority, summary, evidence, artifacts,
     changesets, unresolved, memory_proposals, usage, artifact_id, created_at)
SELECT id, agent_id, NULL, task_id, status, 'SUBAGENT_INFERENCE', summary, evidence, artifacts,
       changesets, unresolved, memory_proposals, usage, artifact_id, created_at
FROM agent_results;

DROP TABLE agent_results;
ALTER TABLE agent_results_m13 RENAME TO agent_results;

CREATE INDEX agent_results_task_idx ON agent_results(task_id);

CREATE TABLE agent_messages_m13 (
    id                  TEXT PRIMARY KEY,
    from_agent_id       TEXT REFERENCES agents(id),
    to_agent_id         TEXT REFERENCES agents(id),
    remote_task_id      TEXT REFERENCES remote_tasks(id),
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    type                TEXT NOT NULL CHECK (type IN
                            ('QUESTION', 'ANSWER', 'EVIDENCE_REQUEST', 'EVIDENCE_RESPONSE',
                             'STATUS', 'BLOCKED', 'COORDINATION')),
    body                TEXT NOT NULL CHECK (
                            length(CAST(body AS BLOB)) BETWEEN 1 AND 4000
                            AND length(trim(body, ' ' || char(9) || char(10) || char(11)
                                                  || char(12) || char(13))) > 0),
    refs                TEXT NOT NULL DEFAULT '[]' CHECK (
                            json_valid(refs) AND json_type(refs) = 'array'
                            AND json_array_length(refs) <= 16),
    in_reply_to         TEXT REFERENCES agent_messages(id),
    priority            TEXT NOT NULL CHECK (priority IN ('LOW', 'NORMAL', 'HIGH')),
    read_at             TEXT,
    created_at          TEXT NOT NULL,
    -- Between two agents, or between an agent and a remote task in place of
    -- the other.
    CHECK ((remote_task_id IS NULL AND from_agent_id IS NOT NULL AND to_agent_id IS NOT NULL)
        OR (remote_task_id IS NOT NULL
            AND (from_agent_id IS NULL) != (to_agent_id IS NULL))),
    CHECK (from_agent_id IS NULL OR to_agent_id IS NULL OR from_agent_id != to_agent_id),
    -- An answer names the question it answers, and only an answer does.
    CHECK ((type = 'ANSWER') = (in_reply_to IS NOT NULL))
) STRICT;

INSERT INTO agent_messages_m13
    (id, from_agent_id, to_agent_id, remote_task_id, task_id, type, body, refs, in_reply_to,
     priority, read_at, created_at)
SELECT id, from_agent_id, to_agent_id, NULL, task_id, type, body, refs, in_reply_to,
       priority, read_at, created_at
FROM agent_messages;

DROP TABLE agent_messages;
ALTER TABLE agent_messages_m13 RENAME TO agent_messages;

CREATE INDEX agent_messages_recipient_idx ON agent_messages(to_agent_id, read_at, created_at);
CREATE INDEX agent_messages_reply_idx ON agent_messages(in_reply_to);
CREATE INDEX agent_messages_remote_idx ON agent_messages(remote_task_id, created_at);
