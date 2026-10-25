-- Runtime plugins and an editor's MCP servers.
--
-- `extensions` is rebuilt by SQLite's own procedure, with foreign key
-- enforcement off and checked before the migration commits, since its
-- checks change: a runtime plugin is stored, read from the system's or the
-- person's configuration only, and installed as an executable skill is; an
-- editor's extension names its session, as a project's names its root; and
-- an enabled extension that needed a person's act records the digest they
-- enabled.

CREATE TABLE extensions_m13 (
    id                  TEXT PRIMARY KEY,
    class               TEXT NOT NULL CHECK (class IN
                            ('DECLARATIVE_SKILL', 'EXECUTABLE_SKILL', 'EXTERNAL_INTEGRATION',
                             'RUNTIME_PLUGIN')),
    publisher           TEXT NOT NULL CHECK (length(publisher) > 0),
    name                TEXT NOT NULL CHECK (length(name) > 0),
    version             TEXT NOT NULL CHECK (length(version) > 0),
    digest              TEXT NOT NULL,
    source              TEXT NOT NULL CHECK (source IN ('SYSTEM', 'USER', 'PROJECT', 'EDITOR')),
    location            TEXT NOT NULL CHECK (length(location) > 0),
    workspace_id        TEXT REFERENCES workspaces(id),
    session_id          TEXT REFERENCES sessions(id),
    status              TEXT NOT NULL CHECK (status IN ('AVAILABLE', 'ENABLED', 'DISABLED')),
    enabled_digest      TEXT,
    installed_identity  TEXT CHECK (installed_identity IS NULL OR json_valid(installed_identity)),
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    UNIQUE (source, location),
    -- A project's extension names its root, and only a project's does.
    CHECK ((source = 'PROJECT') = (workspace_id IS NOT NULL)),
    -- An editor's extension names its session, and only an editor's does;
    -- an editor passes MCP servers only.
    CHECK ((source = 'EDITOR') = (session_id IS NOT NULL)),
    CHECK (source <> 'EDITOR' OR class = 'EXTERNAL_INTEGRATION'),
    -- A runtime plugin is the system's or the person's.
    CHECK (class <> 'RUNTIME_PLUGIN' OR source IN ('SYSTEM', 'USER')),
    -- Only an executable skill or a runtime plugin is installed.
    CHECK (installed_identity IS NULL OR class IN ('EXECUTABLE_SKILL', 'RUNTIME_PLUGIN')),
    -- An enabled extension that needed a person's act keeps the digest
    -- they enabled.
    CHECK (NOT (status = 'ENABLED'
                AND (source IN ('PROJECT', 'EDITOR') OR class = 'RUNTIME_PLUGIN'))
           OR enabled_digest IS NOT NULL)
) STRICT;

INSERT INTO extensions_m13
    (id, class, publisher, name, version, digest, source, location, workspace_id,
     session_id, status, enabled_digest, installed_identity, created_at, updated_at)
SELECT id, class, publisher, name, version, digest, source, location, workspace_id,
       NULL, status, enabled_digest, installed_identity, created_at, updated_at
FROM extensions;

DROP TABLE extensions;
ALTER TABLE extensions_m13 RENAME TO extensions;

CREATE INDEX extensions_name_idx ON extensions(class, name);
CREATE INDEX extensions_workspace_idx ON extensions(workspace_id);
CREATE INDEX extensions_session_idx ON extensions(session_id);

-- ------------------------------------------------------------------------------
-- One run of a runtime plugin. Its agreed interfaces and its identity are JSON,
-- low-frequency extension metadata. A run's process is recorded once it is
-- launched.
-- ------------------------------------------------------------------------------

CREATE TABLE plugin_instances (
    id              TEXT PRIMARY KEY,
    extension_id    TEXT NOT NULL REFERENCES extensions(id),
    identity        TEXT NOT NULL CHECK (json_valid(identity)),
    interfaces      TEXT NOT NULL CHECK (json_valid(interfaces)),
    status          TEXT NOT NULL CHECK (status IN ('STARTING', 'RUNNING', 'UNHEALTHY', 'STOPPED')),
    process_id      TEXT REFERENCES processes(id),
    started_at      TEXT NOT NULL,
    ended_at        TEXT,
    failure         TEXT,
    -- A run that stopped says when, and only one that stopped does.
    CHECK ((status = 'STOPPED') = (ended_at IS NOT NULL))
) STRICT;

-- At most one run of a plugin that has not stopped.
CREATE UNIQUE INDEX plugin_instances_live_idx ON plugin_instances(extension_id)
    WHERE status <> 'STOPPED';
