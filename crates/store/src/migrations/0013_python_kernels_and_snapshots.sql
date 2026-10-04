-- The persistent Python kernel and its saved namespaces.
--
-- On 2026-10-03. Every row here is written by an event in the same commit.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- Kernels
-- ------------------------------------------------------------------------------

CREATE TABLE python_kernels (
    id                         TEXT PRIMARY KEY,
    session_id                 TEXT NOT NULL REFERENCES sessions(id),
    agent_id                   TEXT NOT NULL,
    workspace_id               TEXT NOT NULL,
    -- The ATTACHED process it runs.
    process_id                 TEXT NOT NULL REFERENCES processes(id),
    runtime_id                 TEXT NOT NULL CHECK (runtime_id <> ''),
    runtime_version            TEXT NOT NULL CHECK (runtime_version <> ''),
    package_fingerprint        TEXT NOT NULL CHECK (package_fingerprint <> ''),
    protocol_version           TEXT NOT NULL CHECK (protocol_version <> ''),
    -- A snapshot an earlier kernel of the session saved. SQLite resolves the
    -- reference when a row is written, so the table may follow.
    restored_from_snapshot_id  TEXT REFERENCES kernel_snapshots(id),
    status                     TEXT NOT NULL CHECK (status IN ('RUNNING', 'ENDED')),
    started_at                 TEXT NOT NULL,
    ended_at                   TEXT,
    end_reason                 TEXT
        CHECK (end_reason IS NULL OR end_reason IN
               ('SHUTDOWN', 'RESTARTED', 'UNRESPONSIVE', 'CRASHED', 'HOST_LOST')),
    -- An end and its reason are set together, and only on an ended kernel.
    CHECK ((status = 'ENDED') = (ended_at IS NOT NULL)),
    CHECK ((status = 'ENDED') = (end_reason IS NOT NULL))
) STRICT;

-- At most one running kernel per session.
CREATE UNIQUE INDEX python_kernels_running_idx
    ON python_kernels(session_id) WHERE status = 'RUNNING';
CREATE INDEX python_kernels_session_idx ON python_kernels(session_id);

-- ------------------------------------------------------------------------------
-- Snapshots
-- ------------------------------------------------------------------------------

CREATE TABLE kernel_snapshots (
    id                   TEXT PRIMARY KEY,
    kernel_id            TEXT NOT NULL REFERENCES python_kernels(id),
    session_id           TEXT NOT NULL REFERENCES sessions(id),
    artifact_id          TEXT NOT NULL REFERENCES artifacts(id),
    runtime_version      TEXT NOT NULL,
    package_fingerprint  TEXT NOT NULL,
    created_at           TEXT NOT NULL
) STRICT;

-- The latest save of a session is what a restore reads.
CREATE INDEX kernel_snapshots_session_idx ON kernel_snapshots(session_id, created_at);

-- `variables[]` and `skipped[]`, one row per name: saved, or skipped with why.
CREATE TABLE kernel_snapshot_variables (
    snapshot_id  TEXT NOT NULL REFERENCES kernel_snapshots(id),
    ordinal      INTEGER NOT NULL CHECK (ordinal >= 0),
    name         TEXT NOT NULL,
    saved        INTEGER NOT NULL CHECK (saved IN (0, 1)),
    type_name    TEXT,
    reason       TEXT
        CHECK (reason IS NULL OR reason IN ('NOT_DURABLE', 'TOO_LARGE', 'UNSERIALIZABLE')),
    -- A saved name has no reason; a skipped one has a reason and a type.
    CHECK ((saved = 1) = (reason IS NULL)),
    CHECK (saved = 1 OR type_name IS NOT NULL),
    PRIMARY KEY (snapshot_id, ordinal),
    UNIQUE (snapshot_id, name)
) STRICT;

