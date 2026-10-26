-- Remote agents.
--
-- A remote agent is an external integration whose protocol is A2A: an
-- integration gains `protocol`, and an A2A one carries the card it was last
-- read with where an MCP one carries its catalog. The card is stored whole
-- as an artifact; its columns are what the host read from it, the interface
-- it chose among them. Present all together or not at all, and only for a
-- remote agent. `catalog_version` counts an A2A integration's cards, as it
-- counts an MCP one's listings, and `protocol_version` is the interface's,
-- present exactly with its card.
--
-- `integrations` is rebuilt by SQLite's own procedure, with foreign key
-- enforcement off and checked before the migration commits, since its
-- checks change.

CREATE TABLE integrations_m13 (
    extension_id        TEXT PRIMARY KEY REFERENCES extensions(id),
    name                TEXT NOT NULL CHECK (length(name) > 0),
    protocol            TEXT NOT NULL CHECK (protocol IN ('MCP', 'A2A')),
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
    -- An MCP server's agreed revision; a remote agent's interface's.
    CHECK ((protocol = 'MCP'
            AND (protocol_version IS NULL OR protocol_version IN ('2025-06-18', '2025-03-26')))
        OR (protocol = 'A2A'
            AND (protocol_version IS NULL OR protocol_version = '1.0'))),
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

INSERT INTO integrations_m13
    (extension_id, name, protocol, config, catalog_version, protocol_version,
     server_description)
SELECT extension_id, name, 'MCP', config, catalog_version, protocol_version, server_description
FROM integrations;

DROP TABLE integrations;
ALTER TABLE integrations_m13 RENAME TO integrations;

CREATE INDEX integrations_name_idx ON integrations(name);

-- A remote agent has no tools of its own: what it is given is a task.
CREATE TRIGGER integration_tools_are_mcp
BEFORE INSERT ON integration_tools
WHEN (SELECT protocol FROM integrations WHERE extension_id = NEW.extension_id) <> 'MCP'
BEGIN
    SELECT RAISE(ABORT, 'a remote agent has no tools');
END;

-- A remote agent takes part only once a person enables it at its card's
-- digest, from any source: enabled, it keeps that digest.
CREATE TRIGGER remote_agents_enable_at_a_digest
BEFORE UPDATE OF status, enabled_digest ON extensions
WHEN NEW.status = 'ENABLED' AND NEW.enabled_digest IS NULL
 AND EXISTS (SELECT 1 FROM integrations
             WHERE extension_id = NEW.id AND protocol = 'A2A')
BEGIN
    SELECT RAISE(ABORT, 'an enabled remote agent keeps the digest a person enabled');
END;
