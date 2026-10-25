-- A process and a sandbox a runtime plugin's run owns.
--
-- Every process was an agent's, on a task, against a workspace, and every
-- sandbox a task's against a workspace. A plugin's run is none of those, so
-- each table gains `plugin_instance_id` and its agent's columns become
-- optional, with a check that exactly one owner is present. Both tables are
-- rebuilt by SQLite's own procedure, with foreign key enforcement off and
-- checked before the migration commits, since other tables reference them.

CREATE TABLE sandboxes_m13 (
    id                  TEXT PRIMARY KEY,
    backend             TEXT NOT NULL,
    workspace_id        TEXT,
    task_id             TEXT REFERENCES tasks(id),
    spec_digest         TEXT NOT NULL,
    spec                TEXT NOT NULL CHECK (json_valid(spec)),
    status              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'ENDED')),
    created_at          TEXT NOT NULL,
    ended_at            TEXT,
    plugin_instance_id  TEXT REFERENCES plugin_instances(id),
    -- An ended sandbox says when, and only an ended one does.
    CHECK ((status = 'ENDED') = (ended_at IS NOT NULL)),
    -- A task's against a workspace, or a plugin's run's.
    CHECK ((workspace_id IS NOT NULL AND task_id IS NOT NULL AND plugin_instance_id IS NULL)
        OR (workspace_id IS NULL AND task_id IS NULL AND plugin_instance_id IS NOT NULL))
) STRICT;

INSERT INTO sandboxes_m13
    (id, backend, workspace_id, task_id, spec_digest, spec, status, created_at, ended_at,
     plugin_instance_id)
SELECT id, backend, workspace_id, task_id, spec_digest, spec, status, created_at, ended_at, NULL
FROM sandboxes;

DROP TABLE sandboxes;
ALTER TABLE sandboxes_m13 RENAME TO sandboxes;
CREATE INDEX sandboxes_task_idx ON sandboxes(task_id);

CREATE TABLE processes_m13 (
    id                   TEXT PRIMARY KEY,
    -- An agent's, on a task, against a workspace, or a plugin's run's.
    owner_agent_id       TEXT,
    task_id              TEXT REFERENCES tasks(id),
    workspace_id         TEXT,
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
    plugin_instance_id   TEXT REFERENCES plugin_instances(id),
    CHECK ((supervisor_identity_backend IS NULL) = (supervisor_identity_handle IS NULL)),
    -- A finished process says when it finished, and a running one does not.
    CHECK ((status IN ('EXITED', 'FAILED', 'CANCELLED', 'LOST')) = (ended_at IS NOT NULL)),
    -- An exit code belongs to a process that exited on its own.
    CHECK (exit_code IS NULL OR status = 'EXITED'),
    CHECK ((owner_agent_id IS NOT NULL AND task_id IS NOT NULL AND workspace_id IS NOT NULL
            AND plugin_instance_id IS NULL)
        OR (owner_agent_id IS NULL AND task_id IS NULL AND workspace_id IS NULL
            AND plugin_instance_id IS NOT NULL))
) STRICT;

INSERT INTO processes_m13
    (id, owner_agent_id, task_id, workspace_id, sandbox_id, operation_id, command,
     lifecycle_class, supervisor_backend, supervisor_identity_backend,
     supervisor_identity_handle, status, started_at, ended_at, stdout_artifact_id,
     stderr_artifact_id, exit_code, plugin_instance_id)
SELECT id, owner_agent_id, task_id, workspace_id, sandbox_id, operation_id, command,
       lifecycle_class, supervisor_backend, supervisor_identity_backend,
       supervisor_identity_handle, status, started_at, ended_at, stdout_artifact_id,
       stderr_artifact_id, exit_code, NULL
FROM processes;

DROP TABLE processes;
ALTER TABLE processes_m13 RENAME TO processes;
CREATE INDEX processes_task_idx ON processes(task_id);
CREATE INDEX processes_operation_idx ON processes(operation_id);
CREATE INDEX processes_plugin_idx ON processes(plugin_instance_id);
