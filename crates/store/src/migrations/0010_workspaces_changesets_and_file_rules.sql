-- Workspaces, change sets, publish journals, rules read from policy files, and
-- who answered an approval.
--
-- On 2026-09-30. Every row here is written by an event in the same commit.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- Workspaces
-- ------------------------------------------------------------------------------

CREATE TABLE workspaces (
    id                         TEXT PRIMARY KEY,
    backend                    TEXT NOT NULL
        CHECK (backend IN ('HOST_DIRECTORY', 'COPY', 'GIT_WORKTREE')),
    -- A root's canonical host directory. NULL on a view, whose directory is
    -- derived from the host's state directory and its id.
    host_path                  TEXT,
    base_ref                   TEXT,
    base_manifest_artifact_id  TEXT REFERENCES artifacts(id),
    parent_workspace_id        TEXT REFERENCES workspaces(id),
    mode                       TEXT NOT NULL
        CHECK (mode IN ('SNAPSHOT_RO', 'OVERLAY_RW', 'LIVE_RW', 'EPHEMERAL')),
    owner_agent_id             TEXT,
    status                     TEXT NOT NULL,
    created_at                 TEXT NOT NULL,
    ended_at                   TEXT,
    -- A root is a LIVE_RW host directory with a path and no parent or base; a
    -- view has a parent and a base manifest and no path.
    CHECK ((parent_workspace_id IS NULL) = (host_path IS NOT NULL)),
    CHECK ((parent_workspace_id IS NULL) = (backend = 'HOST_DIRECTORY')),
    CHECK ((parent_workspace_id IS NULL) = (mode = 'LIVE_RW')),
    CHECK ((parent_workspace_id IS NULL) = (base_manifest_artifact_id IS NULL)),
    CHECK ((status IN ('PUBLISHED', 'DISCARDED', 'FAILED', 'LOST', 'CORRUPT'))
           = (ended_at IS NOT NULL))
) STRICT;

-- One root per directory. NULLs are distinct in a SQLite unique index, so
-- views, which have none, are unconstrained.
CREATE UNIQUE INDEX workspaces_root_path_idx ON workspaces(host_path);
CREATE INDEX workspaces_parent_idx ON workspaces(parent_workspace_id);

-- ------------------------------------------------------------------------------
-- Change sets
-- ------------------------------------------------------------------------------

CREATE TABLE workspace_changesets (
    id                   TEXT PRIMARY KEY,
    source_workspace_id  TEXT NOT NULL REFERENCES workspaces(id),
    target_workspace_id  TEXT NOT NULL REFERENCES workspaces(id),
    base_ref             TEXT NOT NULL,
    diff_artifact_id     TEXT NOT NULL REFERENCES artifacts(id),
    status               TEXT NOT NULL CHECK (status IN
        ('CREATED', 'REVIEWED', 'PUBLISHING', 'PUBLISHED', 'CONFLICTED', 'REJECTED')),
    created_at           TEXT NOT NULL,
    CHECK (source_workspace_id != target_workspace_id)
) STRICT;

CREATE INDEX workspace_changesets_source_idx ON workspace_changesets(source_workspace_id);
CREATE INDEX workspace_changesets_target_idx ON workspace_changesets(target_workspace_id);

-- `file_changes[]`, one row per path, so a change set can be found by the
-- files it touches. Immutable once inserted.
CREATE TABLE workspace_file_changes (
    changeset_id         TEXT NOT NULL REFERENCES workspace_changesets(id),
    path                 TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('ADDED', 'MODIFIED', 'DELETED')),
    base_hash            TEXT,
    target_hash          TEXT,
    executable           INTEGER CHECK (executable IN (0, 1)),
    content_artifact_id  TEXT REFERENCES artifacts(id),
    PRIMARY KEY (changeset_id, path),
    -- An addition has no base and a deletion no target; a target is a hash, a
    -- mode and stored content together.
    CHECK ((kind = 'ADDED') = (base_hash IS NULL)),
    CHECK ((kind = 'DELETED') = (target_hash IS NULL)),
    CHECK ((target_hash IS NULL) = (executable IS NULL)),
    CHECK ((target_hash IS NULL) = (content_artifact_id IS NULL))
) STRICT, WITHOUT ROWID;

CREATE INDEX workspace_file_changes_path_idx ON workspace_file_changes(path);

CREATE TABLE workspace_changeset_tests (
    changeset_id  TEXT NOT NULL REFERENCES workspace_changesets(id),
    position      INTEGER NOT NULL CHECK (position >= 0),
    artifact_id   TEXT NOT NULL REFERENCES artifacts(id),
    PRIMARY KEY (changeset_id, position)
) STRICT, WITHOUT ROWID;

-- ------------------------------------------------------------------------------
-- Publish journals
-- ------------------------------------------------------------------------------

CREATE TABLE publish_journals (
    id                   TEXT PRIMARY KEY,
    changeset_id         TEXT NOT NULL REFERENCES workspace_changesets(id),
    target_workspace_id  TEXT NOT NULL REFERENCES workspaces(id),
    operation_id         TEXT NOT NULL REFERENCES operations(id),
    status               TEXT NOT NULL CHECK (status IN ('OPEN', 'COMPLETED', 'ROLLED_BACK')),
    started_at           TEXT NOT NULL,
    ended_at             TEXT,
    CHECK ((status = 'OPEN') = (ended_at IS NULL))
) STRICT;

-- At most one open journal per change set: two publishes of one change set at
-- once would each take the other's writes for a conflict.
CREATE UNIQUE INDEX publish_journals_open_idx
    ON publish_journals(changeset_id) WHERE status = 'OPEN';

CREATE TABLE publish_journal_backups (
    journal_id          TEXT NOT NULL REFERENCES publish_journals(id),
    path                TEXT NOT NULL,
    -- NULL for a file the change set adds: there was nothing to keep.
    backup_artifact_id  TEXT REFERENCES artifacts(id),
    PRIMARY KEY (journal_id, path)
) STRICT, WITHOUT ROWID;

-- ------------------------------------------------------------------------------
-- Rules read from policy files
-- ------------------------------------------------------------------------------

-- The file a rule was read from, NULL on a rule an approval created; when it
-- was withdrawn; and the digest of its content, so an unchanged rule loaded
-- again is found rather than recorded twice. The digest is storage's own: it
-- identifies a rule within its file, it is not a field of `PolicyRule`.
ALTER TABLE policy_rules ADD COLUMN provenance TEXT;
ALTER TABLE policy_rules ADD COLUMN revoked_at TEXT;
ALTER TABLE policy_rules ADD COLUMN file_rule_digest TEXT
    CHECK ((file_rule_digest IS NULL) = (provenance IS NULL));

CREATE INDEX policy_rules_provenance_idx ON policy_rules(provenance)
    WHERE provenance IS NOT NULL;

-- ------------------------------------------------------------------------------
-- Who answered an approval
-- ------------------------------------------------------------------------------

-- Nullable: every request answered before this column existed, and every
-- request not yet answered, names nobody.
ALTER TABLE approval_requests ADD COLUMN resolved_by TEXT REFERENCES principals(id);
