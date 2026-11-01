-- Extensions and MCP, the records.
--
-- An MCP integration's resources and prompts, listed with its tools; a
-- task's taint, the host's record beside the task that it read from a
-- private source; a trusted folder's project instruction files, as the host
-- last read them and whether that content is accepted; and the credential
-- source `OAUTH_SESSION`, an `OAUTH` binding's one source.
--
-- `credential_bindings` is rebuilt to change its checks, by SQLite's own
-- procedure, with foreign key enforcement off and checked before the
-- migration commits, keeping every row, as 0032 rebuilt it. No row it keeps
-- is an `OAUTH` binding: `credentials.toml` refused that type until this
-- milestone, so the new checks hold of every stored row.
--
-- An OAuth session's record and tokens are not here: they are files under
-- the host's state directory and a keyring entry, as a ChatGPT account's
-- are.
--
-- Numbered 0038, took 0034 to 0037 (note). Every row of the four new tables
-- commits with its event.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- Credential bindings: `OAUTH_SESSION` joins the sources
-- ------------------------------------------------------------------------------

CREATE TABLE credential_bindings_m19 (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    credential_type         TEXT NOT NULL CHECK (credential_type IN
                                ('API_KEY', 'OAUTH', 'SUBSCRIPTION', 'CLOUD_IDENTITY', 'NONE')),
    provider_or_integration TEXT NOT NULL,
    principal_id            TEXT NOT NULL REFERENCES principals(id),
    storage_ref             TEXT NOT NULL CHECK (
                                json_valid(storage_ref) AND json_type(storage_ref) = 'array'),
    policy_tags             TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(policy_tags) AND json_type(policy_tags) = 'array'),
    status                  TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    -- A process's binding's destinations and whether it is revealed (0035).
    destinations            TEXT NOT NULL DEFAULT '[]' CHECK (
        json_valid(destinations) AND json_type(destinations) = 'array'
        AND json_array_length(destinations) <= 8
        AND (destinations = '[]' OR substr(provider_or_integration, 1, 8) = 'process:')),
    reveal                  INTEGER NOT NULL DEFAULT 0 CHECK (
        reveal IN (0, 1)
        AND (CASE
                 WHEN substr(provider_or_integration, 1, 8) = 'process:'
                 THEN credential_type = 'API_KEY' AND ((destinations <> '[]') <> (reveal = 1))
                 ELSE reveal = 0
             END)),
    -- The form a stand-in's credential takes in a request (0036).
    injection               TEXT CHECK (
        injection IS NULL
        OR (substr(provider_or_integration, 1, 8) = 'process:'
            AND destinations <> '[]'
            AND json_valid(injection)
            AND json_type(injection) = 'object'
            AND json_extract(injection, '$.kind') IN ('BEARER', 'BASIC', 'HEADER'))),
    -- A subscription is read from its account alone, and an account is read
    -- for a subscription alone. Any other binding has at most its two
    -- sources, a keyring entry and an environment variable, so each place is
    -- checked (a CHECK may not read the array with a subquery).
    CHECK (credential_type <> 'SUBSCRIPTION' OR (
        json_array_length(storage_ref) = 1
        AND json_extract(storage_ref, '$[0].kind') = 'ACCOUNT')),
    CHECK (credential_type = 'SUBSCRIPTION' OR (
        json_array_length(storage_ref) <= 2
        AND coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'ACCOUNT'
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'ACCOUNT')),
    -- An OAuth binding is read from its own integration's session alone, and
    -- a session is read for an OAuth binding alone.
    CHECK (credential_type <> 'OAUTH' OR (
        json_array_length(storage_ref) = 1
        AND json_extract(storage_ref, '$[0].kind') = 'OAUTH_SESSION'
        AND json_extract(storage_ref, '$[0].integration') = provider_or_integration)),
    CHECK (credential_type = 'OAUTH' OR (
        coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'OAUTH_SESSION'
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'OAUTH_SESSION'))
) STRICT;

INSERT INTO credential_bindings_m19
    (id, name, credential_type, provider_or_integration, principal_id, storage_ref,
     policy_tags, status, destinations, reveal, injection)
SELECT id, name, credential_type, provider_or_integration, principal_id, storage_ref,
       policy_tags, status, destinations, reveal, injection
FROM credential_bindings;

DROP TABLE credential_bindings;
ALTER TABLE credential_bindings_m19 RENAME TO credential_bindings;

-- ------------------------------------------------------------------------------
-- An integration's resources and prompts
-- ------------------------------------------------------------------------------

-- One row per resource or template its server listed, replaced whole with
-- each listing of its catalog, which `integration.catalog.updated` records:
-- a URI is read only when its server listed it, so one no longer listed is
-- not kept. A URI is at most 2,048 bytes (**Provisional**).
CREATE TABLE integration_resources (
    extension_id        TEXT NOT NULL REFERENCES integrations(extension_id),
    uri                 TEXT NOT NULL CHECK (length(CAST(uri AS BLOB)) BETWEEN 1 AND 2048),
    template            INTEGER NOT NULL CHECK (template IN (0, 1)),
    name                TEXT NOT NULL CHECK (length(name) > 0),
    title               TEXT,
    description         TEXT,
    media_type          TEXT CHECK (media_type IS NULL OR length(media_type) > 0),
    catalog_version     INTEGER NOT NULL CHECK (catalog_version >= 1),
    PRIMARY KEY (extension_id, template, uri)
) STRICT;

-- One row per prompt its server listed, replaced whole with each listing.
-- Its arguments are a JSON array of `{name, description?, required}`, read
-- back through the typed record.
CREATE TABLE integration_prompts (
    extension_id        TEXT NOT NULL REFERENCES integrations(extension_id),
    name                TEXT NOT NULL CHECK (length(name) > 0),
    title               TEXT,
    description         TEXT,
    arguments           TEXT NOT NULL DEFAULT '[]' CHECK (
                            json_valid(arguments) AND json_type(arguments) = 'array'),
    catalog_version     INTEGER NOT NULL CHECK (catalog_version >= 1),
    PRIMARY KEY (extension_id, name)
) STRICT;

-- A remote agent has neither, as it has no tools (0029).
CREATE TRIGGER integration_resources_are_mcp
BEFORE INSERT ON integration_resources
WHEN (SELECT protocol FROM integrations WHERE extension_id = NEW.extension_id) <> 'MCP'
BEGIN
    SELECT RAISE(ABORT, 'a remote agent has no resources');
END;

CREATE TRIGGER integration_prompts_are_mcp
BEFORE INSERT ON integration_prompts
WHEN (SELECT protocol FROM integrations WHERE extension_id = NEW.extension_id) <> 'MCP'
BEGIN
    SELECT RAISE(ABORT, 'a remote agent has no prompts');
END;

-- ------------------------------------------------------------------------------
-- A task's taint
-- ------------------------------------------------------------------------------

-- One per task and kind, written by `task.tainted` in the commit of the
-- result that caused it, and never cleared within its task: no statement
-- of the store updates or deletes one but a session's deletion, which
-- removes its tasks' taints with them. The source and the read are carried
-- unchanged as a taint passes between parent and child or to a fork, and
-- `from_task_id` names the task it passed from.
CREATE TABLE task_taints (
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    kind                TEXT NOT NULL CHECK (kind IN ('PRIVATE_DATA')),
    integration_id      TEXT NOT NULL REFERENCES extensions(id),
    operation_id        TEXT NOT NULL REFERENCES operations(id),
    from_task_id        TEXT REFERENCES tasks(id),
    tainted_at          TEXT NOT NULL,
    PRIMARY KEY (task_id, kind),
    CHECK (from_task_id IS NULL OR from_task_id <> task_id)
) STRICT;

CREATE INDEX task_taints_from_idx ON task_taints(from_task_id) WHERE from_task_id IS NOT NULL;

-- ------------------------------------------------------------------------------
-- Project instruction files
-- ------------------------------------------------------------------------------

-- One per folder and path, the folder by its root workspace, so every
-- session working in it reads the same record; nothing is recorded for an
-- untrusted folder. Accepted content has the time it was accepted, and the
-- person who accepted it when one did. A session's deletion touches none,
-- the rows being the folder's.
CREATE TABLE instruction_files (
    workspace_id        TEXT NOT NULL REFERENCES workspaces(id),
    path                TEXT NOT NULL CHECK (length(path) > 0),
    digest              TEXT NOT NULL CHECK (length(digest) > 0),
    accepted            INTEGER NOT NULL CHECK (accepted IN (0, 1)),
    accepted_by         TEXT REFERENCES principals(id),
    accepted_at         TEXT,
    read_at             TEXT NOT NULL,
    PRIMARY KEY (workspace_id, path),
    CHECK ((accepted = 1) = (accepted_at IS NOT NULL)),
    CHECK (accepted_by IS NULL OR accepted = 1)
) STRICT;

-- A folder's, never a view's: a child reads instruction files from the
-- person's folder, never its own view.
CREATE TRIGGER instruction_files_are_a_folders
BEFORE INSERT ON instruction_files
WHEN (SELECT parent_workspace_id FROM workspaces WHERE id = NEW.workspace_id) IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'an instruction file is a folder''s, recorded by its root workspace');
END;
