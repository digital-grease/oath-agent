-- Undo's records.
--
-- A folder's scans, one sequence per root workspace; a restore point for
-- each span of a root agent's work in its folder, taken by one scan and
-- closed by another; the restore store's rows, a blob per content, state or
-- change list by its digest, which no artifact and no event names, the
-- contents a folder's latest state holds and the contents a closed restore
-- point's change list needs; and a person's restore, its journal, the
-- restore points it undoes and the paths it may write. Nothing writes them
-- yet: do.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades. No table is rebuilt and no row rewritten; every
-- table is new.

-- ------------------------------------------------------------------------------
-- The restore store's blobs
-- ------------------------------------------------------------------------------

-- One content, scan state or change list, by its digest, kept under the data
-- directory at `restore/<two hex>/<digest>`, compressed as an artifact's blob
-- is. Outside the artifact record model: no event names a file version, so a
-- row goes once nothing needs it.
CREATE TABLE restore_blobs (
    digest       TEXT PRIMARY KEY CHECK (length(digest) > 0),
    size         INTEGER NOT NULL CHECK (size >= 0),
    stored_size  INTEGER NOT NULL CHECK (stored_size >= 0),
    compression  TEXT NOT NULL CHECK (compression IN ('none', 'zstd')),
    stored_at    TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- ------------------------------------------------------------------------------
-- A folder's scans
-- ------------------------------------------------------------------------------

CREATE TABLE workspace_scans (
    id            TEXT PRIMARY KEY,
    workspace_id  TEXT NOT NULL REFERENCES workspaces(id),
    -- Its place in the folder's sequence, from 1.
    seq           INTEGER NOT NULL CHECK (seq >= 1),
    -- Its state whole, or a difference from the scan before.
    whole         INTEGER NOT NULL CHECK (whole IN (0, 1)),
    state_digest  TEXT REFERENCES restore_blobs(digest),
    status        TEXT NOT NULL CHECK (status IN ('KEPT', 'EXPIRED')),
    coverage      TEXT NOT NULL CHECK (coverage IN ('WHOLE', 'PARTIAL', 'NONE')),
    -- How many paths it did not keep, by reason: a JSON object of counts.
    not_kept      TEXT NOT NULL DEFAULT '{}' CHECK (
                      json_valid(not_kept) AND json_type(not_kept) = 'object'),
    entries       INTEGER NOT NULL CHECK (entries >= 0),
    stored_bytes  INTEGER NOT NULL CHECK (stored_bytes >= 0),
    taken_at      TEXT NOT NULL,
    UNIQUE (workspace_id, seq),
    -- A folder's first scan is whole, and an expired one's state is gone.
    CHECK (seq > 1 OR whole = 1),
    CHECK (status = 'KEPT' OR state_digest IS NULL)
) STRICT;

CREATE TRIGGER workspace_scans_are_a_folders
BEFORE INSERT ON workspace_scans
WHEN (SELECT parent_workspace_id FROM workspaces WHERE id = NEW.workspace_id) IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a scan is a folder''s, recorded by its root workspace');
END;

-- ------------------------------------------------------------------------------
-- What a folder's latest state holds
-- ------------------------------------------------------------------------------

-- `holders` is a derived count on the restore store's own rows, the paths
-- of the folder's latest state holding the content, which doctor recomputes;
-- `released_seq` is the scan at which its holders last fell to none.
CREATE TABLE restore_contents (
    workspace_id  TEXT NOT NULL REFERENCES workspaces(id),
    digest        TEXT NOT NULL REFERENCES restore_blobs(digest),
    holders       INTEGER NOT NULL CHECK (holders >= 0),
    released_seq  INTEGER CHECK (released_seq IS NULL OR released_seq >= 1),
    -- Released exactly when no path holds it (the milestone's).
    CHECK ((holders = 0) = (released_seq IS NOT NULL)),
    PRIMARY KEY (workspace_id, digest)
) STRICT, WITHOUT ROWID;

-- Whether any row still names a blob, asked before its row and its file go
-- (the milestone's).
CREATE INDEX restore_contents_digest_idx ON restore_contents(digest);

CREATE TRIGGER restore_contents_are_a_folders
BEFORE INSERT ON restore_contents
WHEN (SELECT parent_workspace_id FROM workspaces WHERE id = NEW.workspace_id) IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'restore content is a folder''s, recorded by its root workspace');
END;

-- ------------------------------------------------------------------------------
-- Restore points
-- ------------------------------------------------------------------------------

CREATE TABLE restore_points (
    id                      TEXT PRIMARY KEY,
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id),
    -- A session's deletion that left one fails at its commit.
    session_id              TEXT NOT NULL REFERENCES sessions(id),
    turn_id                 TEXT REFERENCES turns(id),
    restore_id              TEXT REFERENCES restore_journals(id),
    reason                  TEXT NOT NULL CHECK (
                                reason IN ('TURN_STARTED', 'TURN_RESUMED', 'RESTORE')),
    status                  TEXT NOT NULL CHECK (status IN ('OPEN', 'CLOSED', 'EXPIRED')),
    coverage                TEXT NOT NULL CHECK (coverage IN ('WHOLE', 'PARTIAL', 'NONE')),
    opened_scan_id          TEXT NOT NULL REFERENCES workspace_scans(id),
    closed_scan_id          TEXT REFERENCES workspace_scans(id),
    closed_by               TEXT CHECK (
                                closed_by IS NULL OR closed_by IN ('WAITED', 'ENDED', 'RECOVERY')),
    checkpoint_id           TEXT REFERENCES runtime_checkpoints(id),
    -- Its changes counted by kind and by writer: a JSON object.
    changes                 TEXT CHECK (
                                changes IS NULL
                                OR (json_valid(changes) AND json_type(changes) = 'object')),
    changes_digest          TEXT REFERENCES restore_blobs(digest),
    -- The directories it left out, at most ten: a JSON array.
    left_out                TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(left_out) AND json_type(left_out) = 'array'
                                AND json_array_length(left_out) <= 10),
    -- Session identities with no key: a deleted one resolves to its
    -- tombstone.
    overlapped_session_ids  TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(overlapped_session_ids)
                                AND json_type(overlapped_session_ids) = 'array'),
    taken_at                TEXT NOT NULL,
    closed_at               TEXT,
    -- One span of a turn or of a restore, and the reason that goes with it.
    CHECK ((turn_id IS NULL) <> (restore_id IS NULL)),
    CHECK ((reason = 'RESTORE') = (restore_id IS NOT NULL)),
    CHECK (checkpoint_id IS NULL OR reason = 'TURN_STARTED'),
    -- A close records its scan, how it closed and when, all or none.
    CHECK ((status = 'OPEN') = (closed_at IS NULL)),
    CHECK ((closed_at IS NULL) = (closed_scan_id IS NULL)),
    CHECK ((closed_at IS NULL) = (closed_by IS NULL)),
    CHECK (status <> 'OPEN' OR (changes IS NULL AND changes_digest IS NULL)),
    CHECK (status <> 'EXPIRED' OR changes_digest IS NULL),
    CHECK (closed_scan_id IS NULL OR closed_scan_id <> opened_scan_id)
) STRICT;

CREATE TRIGGER restore_points_are_a_folders
BEFORE INSERT ON restore_points
WHEN (SELECT parent_workspace_id FROM workspaces WHERE id = NEW.workspace_id) IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a restore point is a folder''s, recorded by its root workspace');
END;

-- What a session's history and a folder's open spans are found by.
CREATE INDEX restore_points_session_idx ON restore_points(session_id, taken_at);
CREATE INDEX restore_points_folder_idx ON restore_points(workspace_id, status);

-- Each content a closed restore point's change list needs, so expiry never
-- removes what undoing it needs.
CREATE TABLE restore_point_contents (
    restore_point_id  TEXT NOT NULL REFERENCES restore_points(id),
    digest            TEXT NOT NULL REFERENCES restore_blobs(digest),
    PRIMARY KEY (restore_point_id, digest)
) STRICT, WITHOUT ROWID;

-- Whether any row still names a blob (the milestone's).
CREATE INDEX restore_point_contents_digest_idx ON restore_point_contents(digest);
CREATE INDEX restore_points_changes_idx ON restore_points(changes_digest)
    WHERE changes_digest IS NOT NULL;
CREATE INDEX workspace_scans_state_idx ON workspace_scans(state_digest)
    WHERE state_digest IS NOT NULL;

-- ------------------------------------------------------------------------------
-- A person's restore
-- ------------------------------------------------------------------------------

CREATE TABLE restore_journals (
    id                    TEXT PRIMARY KEY,
    -- A session's deletion that left one fails at its commit.
    session_id            TEXT NOT NULL REFERENCES sessions(id),
    workspace_id          TEXT NOT NULL REFERENCES workspaces(id),
    requested_by          TEXT NOT NULL REFERENCES principals(id),
    -- What it undoes, and what that names.
    target                TEXT NOT NULL CHECK (target IN ('TURN', 'BEFORE', 'RESTORE')),
    target_turn_id        TEXT REFERENCES turns(id),
    target_restore_id     TEXT REFERENCES restore_journals(id),
    plan_digest           TEXT NOT NULL CHECK (length(plan_digest) > 0),
    -- The plan stored whole, which the one reference walk reads.
    plan_artifact_id      TEXT NOT NULL REFERENCES artifacts(id),
    own_point_id          TEXT REFERENCES restore_points(id),
    folder_outcome        TEXT CHECK (
                              folder_outcome IS NULL OR folder_outcome IN ('WRITTEN', 'PUT_BACK')),
    -- Its staging directories, each its path relative to the folder's root,
    -- each recorded in a commit of its own before it is made: a JSON array,
    -- where recovery looks and nowhere else.
    staging               TEXT NOT NULL DEFAULT '[]' CHECK (
                              json_valid(staging) AND json_type(staging) = 'array'),
    -- Why it rolls back, recorded with ROLLING_BACK before the first
    -- rollback write and kept once ROLLED_BACK (the milestone's).
    rollback_reason       TEXT CHECK (rollback_reason IS NULL OR length(rollback_reason) > 0),
    -- A second restore point of the restore, around a rollback that follows
    -- its own point's close.
    rollback_point_id     TEXT REFERENCES restore_points(id),
    checkpoint_id         TEXT REFERENCES runtime_checkpoints(id),
    -- No key: a session the journal's completion creates.
    fork_session_id       TEXT,
    unarchive_session_id  TEXT REFERENCES sessions(id),
    status                TEXT NOT NULL CHECK (
                              status IN ('OPEN', 'ROLLING_BACK', 'COMPLETED', 'ROLLED_BACK')),
    started_at            TEXT NOT NULL,
    ended_at              TEXT,
    -- OPEN and ROLLING_BACK are a journal unsettled, the one state of a
    -- folder's at most one such journal.
    CHECK ((status IN ('OPEN', 'ROLLING_BACK')) = (ended_at IS NULL)),
    -- A rollback says why from the commit that decides it on; a journal
    -- never rolled back says nothing of one.
    CHECK (status <> 'ROLLING_BACK' OR rollback_reason IS NOT NULL),
    CHECK (status NOT IN ('OPEN', 'COMPLETED') OR rollback_reason IS NULL),
    CHECK (rollback_point_id IS NULL OR status IN ('ROLLING_BACK', 'ROLLED_BACK')),
    CHECK (rollback_point_id IS NULL OR
           (own_point_id IS NOT NULL AND rollback_point_id <> own_point_id)),
    CHECK ((target = 'RESTORE') = (target_restore_id IS NOT NULL)),
    CHECK ((target = 'RESTORE') = (target_turn_id IS NULL)),
    -- An undo forks from a checkpoint, a redo brings the original back.
    CHECK ((target = 'RESTORE') = (checkpoint_id IS NULL)),
    CHECK ((target = 'RESTORE') = (fork_session_id IS NULL)),
    CHECK ((target = 'RESTORE') = (unarchive_session_id IS NOT NULL)),
    CHECK (NOT (status = 'COMPLETED' AND folder_outcome = 'PUT_BACK')),
    CHECK (NOT (status = 'ROLLED_BACK' AND folder_outcome = 'WRITTEN')),
    -- A rollback once begun is only ever continued: its folder is never
    -- recorded written, and none is put back before a rollback is recorded.
    CHECK (NOT (status = 'ROLLING_BACK' AND folder_outcome = 'WRITTEN')),
    CHECK (NOT (status = 'OPEN' AND folder_outcome = 'PUT_BACK'))
) STRICT;

CREATE TRIGGER restore_journals_are_a_folders
BEFORE INSERT ON restore_journals
WHEN (SELECT parent_workspace_id FROM workspaces WHERE id = NEW.workspace_id) IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a restore is a folder''s, recorded by its root workspace');
END;

-- At most one unsettled restore per folder, OPEN or ROLLING_BACK: a second
-- would take the first's writes for changes.
CREATE UNIQUE INDEX restore_journals_open_idx
    ON restore_journals(workspace_id) WHERE status IN ('OPEN', 'ROLLING_BACK');
CREATE INDEX restore_journals_session_idx ON restore_journals(session_id, started_at);

-- The restore points a restore undoes, newest first by `ordinal`.
CREATE TABLE restore_journal_points (
    journal_id        TEXT NOT NULL REFERENCES restore_journals(id),
    ordinal           INTEGER NOT NULL CHECK (ordinal >= 0),
    restore_point_id  TEXT NOT NULL REFERENCES restore_points(id),
    PRIMARY KEY (journal_id, ordinal),
    UNIQUE (journal_id, restore_point_id)
) STRICT, WITHOUT ROWID;

-- The paths a restore may write, recorded with it once: `ordinal` is the
-- `n` of its temporaries' names in its staging directories,
-- `.oath-restore.<journal>/`, each named for its role and its path:
-- `new.<n>`, `old.<n>`, `back.<n>` and `undone.<n>`. Whether each was written
-- is read from the folder.
CREATE TABLE restore_journal_paths (
    journal_id  TEXT NOT NULL REFERENCES restore_journals(id),
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    path        TEXT NOT NULL CHECK (length(path) > 0),
    PRIMARY KEY (journal_id, ordinal),
    UNIQUE (journal_id, path)
) STRICT, WITHOUT ROWID;
