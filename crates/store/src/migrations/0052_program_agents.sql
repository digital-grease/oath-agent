-- Program agents, and the tasks they are given.
--
-- A program agent is another vendor's agent program that this host runs in a
-- sandbox: an external integration whose protocol is `PROGRAM`. It has no
-- card, no catalog and no protocol version of its own to record; its
-- configuration is all there is of it, and a person enables it at that
-- configuration's digest, as they enable a remote agent at its card's.
--
-- `program_tasks` holds each task one is given, recorded before anything
-- starts, with the local task carrying its contract and the operation that
-- delegated it. The view it works in is made for it and recorded with it, and
-- shared only with the tasks that `continues` it one after another, in the same
-- conversation. Its process arrives with its start, and a later one each time it is taken up
-- again: `runs` counts them and `worked_ms` adds up how long it worked. A task
-- whose program stopped with something to take up is paused, `pause` saying
-- why, and neither running nor ended. `ending` is present exactly when
-- `ended_at` is.
--
-- Three tables are rebuilt to change their checks, by SQLite's own procedure,
-- with foreign key enforcement off and checked before the migration commits,
-- keeping every row:
--
--   * `integrations`, its protocols admitting `PROGRAM`. The triggers that
--     read it are dropped first and made again after, since a table a trigger
--     names cannot be renamed into place while the trigger stands.
--   * `agent_results`, a program's task a third source of one beside a child
--     and a remote task, an assertion as a remote task's is.
--   * `agent_messages`, a program's task at one end in place of a child, as a
--     remote task may be.
--
-- A verdict on a change set names the program's task that gave it, where a
-- program was the verifier: its checks ran in the name of the agent that
-- delegated it, which `verifier_agent_id` then is.
--
-- Numbered 0052, the next after 0051. No event payload's schema version moves:
-- the new events and members are additive.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

DROP TRIGGER integration_tools_are_mcp;
DROP TRIGGER integration_resources_are_mcp;
DROP TRIGGER integration_prompts_are_mcp;
DROP TRIGGER remote_agents_enable_at_a_digest;

CREATE TABLE integrations_programs (
    extension_id        TEXT PRIMARY KEY REFERENCES extensions(id),
    name                TEXT NOT NULL CHECK (length(name) > 0),
    protocol            TEXT NOT NULL CHECK (protocol IN ('MCP', 'A2A', 'PROGRAM')),
    config              TEXT NOT NULL CHECK (json_valid(config)),
    catalog_version     INTEGER NOT NULL DEFAULT 0 CHECK (catalog_version >= 0),
    protocol_version    TEXT,
    server_description  TEXT,
    card_artifact_id    TEXT REFERENCES artifacts(id),
    card_digest         TEXT,
    card_name           TEXT,
    card_agent_version  TEXT,
    card_description    TEXT,
    card_endpoint       TEXT,
    card_tenant         TEXT,
    card_streaming      INTEGER CHECK (card_streaming IS NULL OR card_streaming IN (0, 1)),
    card_fetched_at     TEXT,
    -- A project's local server's program (0043).
    program             TEXT CHECK (program IS NULL OR json_valid(program)),
    -- An MCP server's agreed revision; a remote agent's interface's; none for
    -- a program, whose protocol is agreed afresh at each start.
    CHECK ((protocol = 'MCP'
            AND (protocol_version IS NULL OR protocol_version IN ('2025-06-18', '2025-03-26')))
        OR (protocol = 'A2A'
            AND (protocol_version IS NULL OR protocol_version = '1.0'))
        OR (protocol = 'PROGRAM' AND protocol_version IS NULL AND catalog_version = 0
            AND program IS NULL)),
    -- What a server says of itself at initialization is MCP's.
    CHECK (protocol = 'MCP' OR server_description IS NULL),
    -- A card is a remote agent's, and is all there or not at all, its
    -- interface's protocol version with it.
    CHECK (protocol = 'A2A' OR card_digest IS NULL),
    CHECK ((card_digest IS NULL) = (card_artifact_id IS NULL)
       AND (card_digest IS NULL) = (card_name IS NULL)
       AND (card_digest IS NULL) = (card_agent_version IS NULL)
       AND (card_digest IS NULL) = (card_description IS NULL)
       AND (card_digest IS NULL) = (card_endpoint IS NULL)
       AND (card_digest IS NULL) = (card_streaming IS NULL)
       AND (card_digest IS NULL) = (card_fetched_at IS NULL)
       AND (card_tenant IS NULL OR card_digest IS NOT NULL)),
    CHECK (protocol = 'MCP' OR (card_digest IS NULL) = (protocol_version IS NULL)),
    CHECK (card_endpoint IS NULL OR length(card_endpoint) > 0)
) STRICT;

INSERT INTO integrations_programs
    (extension_id, name, protocol, config, catalog_version, protocol_version,
     server_description, card_artifact_id, card_digest, card_name, card_agent_version,
     card_description, card_endpoint, card_tenant, card_streaming, card_fetched_at, program)
SELECT extension_id, name, protocol, config, catalog_version, protocol_version,
       server_description, card_artifact_id, card_digest, card_name, card_agent_version,
       card_description, card_endpoint, card_tenant, card_streaming, card_fetched_at, program
FROM integrations;

DROP TABLE integrations;
ALTER TABLE integrations_programs RENAME TO integrations;

CREATE INDEX integrations_name_idx ON integrations(name);

-- Only an MCP server has tools, resources or prompts: a remote agent and a
-- program are given a task.
CREATE TRIGGER integration_tools_are_mcp
BEFORE INSERT ON integration_tools
WHEN (SELECT protocol FROM integrations WHERE extension_id = NEW.extension_id) <> 'MCP'
BEGIN
    SELECT RAISE(ABORT, 'only an MCP server has tools');
END;

CREATE TRIGGER integration_resources_are_mcp
BEFORE INSERT ON integration_resources
WHEN (SELECT protocol FROM integrations WHERE extension_id = NEW.extension_id) <> 'MCP'
BEGIN
    SELECT RAISE(ABORT, 'only an MCP server has resources');
END;

CREATE TRIGGER integration_prompts_are_mcp
BEFORE INSERT ON integration_prompts
WHEN (SELECT protocol FROM integrations WHERE extension_id = NEW.extension_id) <> 'MCP'
BEGIN
    SELECT RAISE(ABORT, 'only an MCP server has prompts');
END;

-- A remote agent takes part only once a person enables it at its card's
-- digest, and a program at its configuration's, from any source: enabled, each
-- keeps that digest.
CREATE TRIGGER remote_agents_enable_at_a_digest
BEFORE UPDATE OF status, enabled_digest ON extensions
WHEN NEW.status = 'ENABLED' AND NEW.enabled_digest IS NULL
 AND EXISTS (SELECT 1 FROM integrations
             WHERE extension_id = NEW.id AND protocol IN ('A2A', 'PROGRAM'))
BEGIN
    SELECT RAISE(ABORT, 'an enabled remote agent or program keeps the digest a person enabled');
END;

CREATE TABLE program_tasks (
    id                     TEXT PRIMARY KEY,
    integration_id         TEXT NOT NULL REFERENCES integrations(extension_id),
    task_id                TEXT NOT NULL UNIQUE REFERENCES tasks(id),
    operation_id           TEXT NOT NULL UNIQUE REFERENCES operations(id),
    requested_by_agent_id  TEXT NOT NULL REFERENCES agents(id),
    session_id             TEXT NOT NULL REFERENCES sessions(id),
    role                   TEXT NOT NULL CHECK (role IN ('EXPLORER', 'IMPLEMENTER', 'VERIFIER')),
    continues              TEXT REFERENCES program_tasks(id),
    model                  TEXT CHECK (model IS NULL
                                       OR length(CAST(model AS BLOB)) BETWEEN 1 AND 256),
    effort                 TEXT CHECK (effort IS NULL
                                       OR length(CAST(effort AS BLOB)) BETWEEN 1 AND 256),
    workspace_id           TEXT REFERENCES workspaces(id),
    process_id             TEXT UNIQUE REFERENCES processes(id),
    runs                   INTEGER NOT NULL DEFAULT 0 CHECK (runs >= 0),
    worked_ms              INTEGER NOT NULL DEFAULT 0 CHECK (worked_ms >= 0),
    -- What it may use, its time among it, as last set.
    limits                 TEXT NOT NULL CHECK (json_valid(limits)
                                       AND json_type(limits) = 'object'),
    program_version        TEXT CHECK (program_version IS NULL
                                       OR length(CAST(program_version AS BLOB)) BETWEEN 1 AND 256),
    conversation_id        TEXT CHECK (conversation_id IS NULL
                                       OR length(CAST(conversation_id AS BLOB)) BETWEEN 1 AND 256),
    pause                  TEXT,
    paused_at              TEXT,
    paused_until           TEXT,
    -- How it goes on, once someone said that it does: being taken up, or by
    -- itself then.
    goes_on                TEXT CHECK (goes_on IS NULL
                                       OR goes_on IN ('NOW', 'WHEN_IT_RETURNS')),
    -- What the program said of its own run, read back through the typed
    -- record; a measurement of nothing.
    report                 TEXT CHECK (report IS NULL
                                       OR (json_valid(report) AND json_type(report) = 'object')),
    ending                 TEXT CHECK (ending IS NULL OR ending IN
                               ('FINISHED', 'FAILED', 'OUT_OF_TIME', 'CANCELLED', 'LOST',
                                'NOT_STARTED')),
    created_at             TEXT NOT NULL,
    started_at             TEXT,
    ended_at               TEXT,
    -- One that started has its process, and only in a view made for it.
    CHECK ((process_id IS NULL) = (started_at IS NULL)),
    CHECK ((process_id IS NULL) = (runs = 0)),
    CHECK (process_id IS NULL OR workspace_id IS NOT NULL),
    -- One that ended says how, and only one that ended.
    CHECK ((ending IS NULL) = (ended_at IS NULL)),
    -- One that never started gave no answer and ran out of no time, and one
    -- with a process did start.
    CHECK (ending IS NULL OR process_id IS NOT NULL
           OR ending IN ('CANCELLED', 'LOST', 'NOT_STARTED')),
    CHECK (ending IS NOT 'NOT_STARTED' OR process_id IS NULL),
    -- Only one that started reported on its run.
    CHECK (report IS NULL OR process_id IS NOT NULL),
    -- Only one that started and has a conversation to take up is paused, and a
    -- pause says since when.
    CHECK (pause IS NULL OR pause IN
               ('QUESTION', 'HOST_STOPPED', 'PLAN_SPENT', 'OUT_OF_TIME', 'BUDGET_SPENT',
                'SESSION_PAUSED')),
    CHECK (pause IS NULL OR (process_id IS NOT NULL AND conversation_id IS NOT NULL)),
    CHECK ((pause IS NULL) = (paused_at IS NULL)),
    CHECK (pause IS NULL OR ended_at IS NULL),
    CHECK (paused_until IS NULL OR pause IS NOT NULL),
    CHECK (goes_on IS NULL OR pause IS NOT NULL),
    CHECK (goes_on IS NOT 'WHEN_IT_RETURNS' OR paused_until IS NOT NULL),
    -- A task goes on from another, never from itself, and a verifier from none.
    CHECK (continues IS NULL OR (continues != id AND role != 'VERIFIER'))
) STRICT;

CREATE INDEX program_tasks_session_idx ON program_tasks(session_id, ended_at);
-- Gone on from once: a task that was to and ended before it took its
-- conversation up left it as it was.
CREATE UNIQUE INDEX program_tasks_continues_idx ON program_tasks(continues)
    WHERE continues IS NOT NULL AND (ended_at IS NULL OR conversation_id IS NOT NULL);
CREATE INDEX program_tasks_open_idx ON program_tasks(ended_at, integration_id);
CREATE INDEX program_tasks_view_idx ON program_tasks(workspace_id);

CREATE TABLE agent_results_programs (
    id                  TEXT PRIMARY KEY,
    agent_id            TEXT UNIQUE REFERENCES agents(id),
    remote_task_id      TEXT UNIQUE REFERENCES remote_tasks(id),
    program_task_id     TEXT UNIQUE REFERENCES program_tasks(id),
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
    -- A child's, a remote task's or a program's, exactly one, and its
    -- authority its source's: a child's inference, any other's assertion.
    CHECK ((agent_id IS NOT NULL) + (remote_task_id IS NOT NULL)
           + (program_task_id IS NOT NULL) = 1),
    CHECK ((agent_id IS NOT NULL) = (authority = 'SUBAGENT_INFERENCE'))
) STRICT;

INSERT INTO agent_results_programs
    (id, agent_id, remote_task_id, program_task_id, task_id, status, authority, summary, evidence,
     artifacts, changesets, unresolved, memory_proposals, usage, artifact_id, created_at)
SELECT id, agent_id, remote_task_id, NULL, task_id, status, authority, summary, evidence,
       artifacts, changesets, unresolved, memory_proposals, usage, artifact_id, created_at
FROM agent_results;

DROP TABLE agent_results;
ALTER TABLE agent_results_programs RENAME TO agent_results;

CREATE INDEX agent_results_task_idx ON agent_results(task_id);

CREATE TABLE agent_messages_programs (
    id                  TEXT PRIMARY KEY,
    from_agent_id       TEXT REFERENCES agents(id),
    to_agent_id         TEXT REFERENCES agents(id),
    remote_task_id      TEXT REFERENCES remote_tasks(id),
    program_task_id     TEXT REFERENCES program_tasks(id),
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
    -- Between two agents, or between an agent and one remote task or program's
    -- task in place of the other.
    CHECK ((remote_task_id IS NULL AND program_task_id IS NULL
            AND from_agent_id IS NOT NULL AND to_agent_id IS NOT NULL)
        OR ((remote_task_id IS NULL) != (program_task_id IS NULL)
            AND (from_agent_id IS NULL) != (to_agent_id IS NULL))),
    CHECK (from_agent_id IS NULL OR to_agent_id IS NULL OR from_agent_id != to_agent_id),
    -- An answer names the question it answers, and only an answer does.
    CHECK ((type = 'ANSWER') = (in_reply_to IS NOT NULL))
) STRICT;

INSERT INTO agent_messages_programs
    (id, from_agent_id, to_agent_id, remote_task_id, program_task_id, task_id, type, body, refs,
     in_reply_to, priority, read_at, created_at)
SELECT id, from_agent_id, to_agent_id, remote_task_id, NULL, task_id, type, body, refs,
       in_reply_to, priority, read_at, created_at
FROM agent_messages;

DROP TABLE agent_messages;
ALTER TABLE agent_messages_programs RENAME TO agent_messages;

CREATE INDEX agent_messages_recipient_idx ON agent_messages(to_agent_id, read_at, created_at);
CREATE INDEX agent_messages_reply_idx ON agent_messages(in_reply_to);
CREATE INDEX agent_messages_remote_idx ON agent_messages(remote_task_id, created_at);
CREATE INDEX agent_messages_program_idx ON agent_messages(program_task_id, created_at);

ALTER TABLE changeset_verifications
    ADD COLUMN program_task_id TEXT REFERENCES program_tasks(id);
