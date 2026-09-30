-- Sandboxes and registered processes.
--
-- In the eighth round. Both rows are inserted by `process.started` and closed by
-- `process.ended`, in the same commits as those events.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades. A sandbox's spec is stored as JSON beside its
-- digest. It is a typed record read back through the domain type, and never a
-- relationship or authority column: the authority it reflects was decided by
-- grants, which have their own table. Storing it whole means the digest can be
-- recomputed from the row, which is what makes the digest worth recording.

CREATE TABLE sandboxes (
    id            TEXT PRIMARY KEY,
    backend       TEXT NOT NULL,
    -- Not a foreign key: workspace views have no table yet.
    workspace_id  TEXT NOT NULL,
    task_id       TEXT NOT NULL REFERENCES tasks(id),
    spec_digest   TEXT NOT NULL,
    spec          TEXT NOT NULL CHECK (json_valid(spec)),
    status        TEXT NOT NULL CHECK (status IN ('ACTIVE', 'ENDED')),
    created_at    TEXT NOT NULL,
    ended_at      TEXT,
    -- An ended sandbox says when, and only an ended one does.
    CHECK ((status = 'ENDED') = (ended_at IS NOT NULL))
) STRICT;

CREATE INDEX sandboxes_task_idx ON sandboxes(task_id);

CREATE TABLE processes (
    id                   TEXT PRIMARY KEY,
    -- All four owners are required (reconciliation).
    owner_agent_id       TEXT NOT NULL,
    task_id              TEXT NOT NULL REFERENCES tasks(id),
    workspace_id         TEXT NOT NULL,
    sandbox_id           TEXT NOT NULL REFERENCES sandboxes(id),
    operation_id         TEXT REFERENCES operations(id),
    -- `CommandLine`: argv, never a shell string.
    command              TEXT NOT NULL CHECK (json_valid(command)),
    lifecycle_class      TEXT NOT NULL CHECK (lifecycle_class IN ('ATTACHED', 'SUPERVISED_DURABLE')),
    supervisor_backend   TEXT,
    -- `SupervisorIdentity`, both halves or neither. Never a PID.
    supervisor_identity_backend  TEXT,
    supervisor_identity_handle   TEXT,
    status               TEXT NOT NULL,
    started_at           TEXT NOT NULL,
    ended_at             TEXT,
    stdout_artifact_id   TEXT REFERENCES artifacts(id),
    stderr_artifact_id   TEXT REFERENCES artifacts(id),
    exit_code            INTEGER,
    CHECK ((supervisor_identity_backend IS NULL) = (supervisor_identity_handle IS NULL)),
    -- A finished process says when it finished, and a running one does not.
    CHECK ((status IN ('EXITED', 'FAILED', 'CANCELLED', 'LOST')) = (ended_at IS NOT NULL)),
    -- An exit code belongs to a process that exited on its own.
    CHECK (exit_code IS NULL OR status = 'EXITED')
) STRICT;

CREATE INDEX processes_task_idx ON processes(task_id);
CREATE INDEX processes_operation_idx ON processes(operation_id);
