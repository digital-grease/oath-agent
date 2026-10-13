-- Extensions: declarative and executable skills and MCP integrations, the
-- tools an agent selected and the skills it activated, and the credential
-- bindings a remote integration uses.
--
-- Settled s of 2026-10-13. Each row commits with the event that records it.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades. A digest is algorithm-tagged text, as a sandbox
-- spec's is. An integration's configuration, a tool's schema and its
-- annotations are JSON, low-frequency extension metadata.

-- ------------------------------------------------------------------------------
-- One row per source and location. `identity` is what was last found there; an
-- executable skill's `installed_identity` is what a person installed, and what
-- runs. A runtime plugin is not stored until the plugin host is built.
-- ------------------------------------------------------------------------------

CREATE TABLE extensions (
    id                  TEXT PRIMARY KEY,
    class               TEXT NOT NULL CHECK (class IN
                            ('DECLARATIVE_SKILL', 'EXECUTABLE_SKILL', 'EXTERNAL_INTEGRATION')),
    publisher           TEXT NOT NULL CHECK (length(publisher) > 0),
    name                TEXT NOT NULL CHECK (length(name) > 0),
    version             TEXT NOT NULL CHECK (length(version) > 0),
    digest              TEXT NOT NULL,
    source              TEXT NOT NULL CHECK (source IN ('SYSTEM', 'USER', 'PROJECT')),
    location            TEXT NOT NULL CHECK (length(location) > 0),
    workspace_id        TEXT REFERENCES workspaces(id),
    status              TEXT NOT NULL CHECK (status IN ('AVAILABLE', 'ENABLED', 'DISABLED')),
    enabled_digest      TEXT,
    installed_identity  TEXT CHECK (installed_identity IS NULL OR json_valid(installed_identity)),
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    UNIQUE (source, location),
    -- A project's extension names its root, and only a project's does.
    CHECK ((source = 'PROJECT') = (workspace_id IS NOT NULL)),
    -- Only an executable skill is installed.
    CHECK (installed_identity IS NULL OR class = 'EXECUTABLE_SKILL'),
    -- A project's enabled extension keeps the digest a person enabled.
    CHECK (NOT (source = 'PROJECT' AND status = 'ENABLED') OR enabled_digest IS NOT NULL)
) STRICT;

CREATE INDEX extensions_name_idx ON extensions(class, name);
CREATE INDEX extensions_workspace_idx ON extensions(workspace_id);

-- ------------------------------------------------------------------------------
-- An MCP integration: its configuration as read, how many times its catalog has
-- been listed, and the protocol revision its server agreed to. Its configured
-- name is unique among integrations, since it is the `<name>` of every local
-- tool name it offers.
-- ------------------------------------------------------------------------------

CREATE TABLE integrations (
    extension_id        TEXT PRIMARY KEY REFERENCES extensions(id),
    name                TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    config              TEXT NOT NULL CHECK (json_valid(config)),
    catalog_version     INTEGER NOT NULL DEFAULT 0 CHECK (catalog_version >= 0),
    protocol_version    TEXT CHECK (protocol_version IS NULL
                            OR protocol_version IN ('2025-06-18', '2025-03-26')),
    server_description  TEXT
) STRICT;

-- ------------------------------------------------------------------------------
-- One tool of an integration's catalog. A tool its server no longer lists is
-- kept, unavailable, so a selection of it is refused saying so. Local names are
-- unique among the tools that are available; at most 64 characters.
-- ------------------------------------------------------------------------------

CREATE TABLE integration_tools (
    extension_id        TEXT NOT NULL REFERENCES integrations(extension_id),
    remote_name         TEXT NOT NULL CHECK (length(remote_name) > 0),
    local_name          TEXT NOT NULL CHECK (length(local_name) BETWEEN 1 AND 64),
    description         TEXT NOT NULL,
    input_schema        TEXT NOT NULL CHECK (json_valid(input_schema)),
    annotations         TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(annotations)),
    classification      TEXT NOT NULL CHECK (classification IN ('READ', 'WRITE')),
    catalog_version     INTEGER NOT NULL CHECK (catalog_version >= 1),
    available           INTEGER NOT NULL CHECK (available IN (0, 1)),
    PRIMARY KEY (extension_id, remote_name)
) STRICT;

CREATE UNIQUE INDEX integration_tools_local_name_idx
    ON integration_tools(local_name) WHERE available = 1;

-- ------------------------------------------------------------------------------
-- A tool an agent selected for its task: what a resumed task's offered tools are
-- rebuilt from. `last_used_at` decides which is dropped when a seventeenth is
-- selected.
-- ------------------------------------------------------------------------------

CREATE TABLE integration_selections (
    agent_id            TEXT NOT NULL REFERENCES agents(id),
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    extension_id        TEXT NOT NULL REFERENCES extensions(id),
    local_name          TEXT NOT NULL CHECK (length(local_name) BETWEEN 1 AND 64),
    selected_at         TEXT NOT NULL,
    last_used_at        TEXT NOT NULL,
    PRIMARY KEY (agent_id, task_id, local_name)
) STRICT;

-- ------------------------------------------------------------------------------
-- A declarative skill an agent activated for its task, at the digest it
-- activated, and each of its files the agent loaded. A skill is activated once
-- per task, and a file loaded once.
-- ------------------------------------------------------------------------------

CREATE TABLE skill_activations (
    agent_id            TEXT NOT NULL REFERENCES agents(id),
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    extension_id        TEXT NOT NULL REFERENCES extensions(id),
    digest              TEXT NOT NULL,
    reference           TEXT CHECK (reference IS NULL OR length(reference) > 0),
    activated_at        TEXT NOT NULL
) STRICT;

CREATE UNIQUE INDEX skill_activations_once_idx
    ON skill_activations(agent_id, task_id, extension_id, coalesce(reference, ''));

-- ------------------------------------------------------------------------------
-- Credential bindings, which no earlier migration made: where a remote
-- integration's credential is read from, never the material. Declared in
-- configuration and stored when the host is built; a binding no longer declared
-- is kept, `REVOKED`.
-- ------------------------------------------------------------------------------

CREATE TABLE credential_bindings (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    credential_type         TEXT NOT NULL CHECK (credential_type IN
                                ('API_KEY', 'OAUTH', 'CLOUD_IDENTITY', 'NONE')),
    provider_or_integration TEXT NOT NULL,
    principal_id            TEXT NOT NULL REFERENCES principals(id),
    storage_ref             TEXT NOT NULL CHECK (
                                json_valid(storage_ref) AND json_type(storage_ref) = 'array'),
    policy_tags             TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(policy_tags) AND json_type(policy_tags) = 'array'),
    status                  TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED'))
) STRICT;

-- ------------------------------------------------------------------------------
-- An approval an executable skill's invocation raised names the skill, so a
-- person sees its identity and version.
-- ------------------------------------------------------------------------------

ALTER TABLE approval_requests ADD COLUMN extension_id TEXT REFERENCES extensions(id);
