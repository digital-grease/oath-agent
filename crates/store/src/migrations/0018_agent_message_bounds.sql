-- The table holds the message rules the domain holds, so a row the domain would
-- refuse cannot be stored: a body that is only white space, which 0017 allowed,
-- and more than sixteen references (`AgentMessage::MAX_REFERENCES`). SQLite's
-- `trim` removes the ASCII white space named here, not all of Unicode's; the
-- domain's own check is the stricter of the two.
--
-- A CHECK cannot be added to a table in place, so the table is rebuilt by
-- SQLite's own procedure, with foreign key enforcement off and checked
-- before the migration commits.

CREATE TABLE agent_messages_bounded (
    id                  TEXT PRIMARY KEY,
    from_agent_id       TEXT NOT NULL REFERENCES agents(id),
    to_agent_id         TEXT NOT NULL REFERENCES agents(id),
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
    CHECK (from_agent_id != to_agent_id),
    -- An answer names the question it answers, and only an answer does.
    CHECK ((type = 'ANSWER') = (in_reply_to IS NOT NULL))
) STRICT;

INSERT INTO agent_messages_bounded
    (id, from_agent_id, to_agent_id, task_id, type, body, refs, in_reply_to,
     priority, read_at, created_at)
SELECT id, from_agent_id, to_agent_id, task_id, type, body, refs, in_reply_to,
       priority, read_at, created_at
FROM agent_messages;

DROP TABLE agent_messages;
ALTER TABLE agent_messages_bounded RENAME TO agent_messages;

CREATE INDEX agent_messages_recipient_idx ON agent_messages(to_agent_id, read_at, created_at);
CREATE INDEX agent_messages_reply_idx ON agent_messages(in_reply_to);
