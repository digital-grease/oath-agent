-- An integration's configured name is unique among the integrations found,
-- which discovery guarantees, not among every one ever recorded. One (source,
-- location) has one record, kept when its file is no longer found, so a
-- configuration moved from one directory to another, or two projects each
-- declaring the same name, would otherwise hold a name twice and refuse the
-- second record, failing the host's build.
--
-- A UNIQUE cannot be dropped in place, so the table is rebuilt by SQLite's
-- own procedure, with foreign key enforcement off and checked before the
-- migration commits.

CREATE TABLE integrations_named (
    extension_id        TEXT PRIMARY KEY REFERENCES extensions(id),
    name                TEXT NOT NULL CHECK (length(name) > 0),
    config              TEXT NOT NULL CHECK (json_valid(config)),
    catalog_version     INTEGER NOT NULL DEFAULT 0 CHECK (catalog_version >= 0),
    protocol_version    TEXT CHECK (protocol_version IS NULL
                            OR protocol_version IN ('2025-06-18', '2025-03-26')),
    server_description  TEXT
) STRICT;

INSERT INTO integrations_named
    (extension_id, name, config, catalog_version, protocol_version, server_description)
SELECT extension_id, name, config, catalog_version, protocol_version, server_description
FROM integrations;

DROP TABLE integrations;
ALTER TABLE integrations_named RENAME TO integrations;

CREATE INDEX integrations_name_idx ON integrations(name);
