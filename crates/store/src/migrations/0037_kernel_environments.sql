-- Packages a person adds for a folder's kernels.
--
-- Each `oath python add` or `oath python remove` records the folder's
-- environment as it now is, written by `kernel.environment.recorded` in the
-- same commit, and marks the folder's last one replaced. The folder is its root
-- workspace, so every session working in it finds the same record. The current
-- environment of a folder is the one not replaced; a record with no
-- requirements says its kernels have none, and has neither a lock nor a digest.
--
-- The requirements are the person's words, a JSON array of strings, read
-- back through the typed record, which checks each. The lock is an
-- artifact; the digest names the environment's directory under the data
-- directory, which is derived state the host builds from the lock and never
-- canonical.
--
-- Numbered 0037: 0036 is egress gateway's. Both are unreleased.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

CREATE TABLE kernel_environments (
    id                TEXT PRIMARY KEY,
    -- The folder, by its root workspace.
    workspace_id      TEXT NOT NULL REFERENCES workspaces(id),
    requirements      TEXT NOT NULL
        CHECK (json_valid(requirements) AND json_type(requirements) = 'array'),
    lock_artifact_id  TEXT REFERENCES artifacts(id),
    digest            TEXT CHECK (digest IS NULL OR digest <> ''),
    runtime_version   TEXT NOT NULL CHECK (runtime_version <> ''),
    -- The folder's record this one replaced: what an add or a remove read
    -- as current, so two at once cannot both take its place.
    replaces          TEXT REFERENCES kernel_environments(id),
    recorded_by       TEXT NOT NULL REFERENCES principals(id),
    recorded_at       TEXT NOT NULL,
    replaced_at       TEXT,
    -- A lock and its digest are present together, and exactly when there
    -- are requirements.
    CHECK ((lock_artifact_id IS NULL) = (digest IS NULL)),
    CHECK ((json_array_length(requirements) = 0) = (digest IS NULL))
) STRICT;

-- One current environment per folder.
CREATE UNIQUE INDEX kernel_environments_current_idx
    ON kernel_environments(workspace_id) WHERE replaced_at IS NULL;
-- At most one record replaces another.
CREATE UNIQUE INDEX kernel_environments_replaces_idx
    ON kernel_environments(replaces) WHERE replaces IS NOT NULL;
-- A folder's history, in time order.
CREATE INDEX kernel_environments_workspace_idx
    ON kernel_environments(workspace_id, recorded_at);
