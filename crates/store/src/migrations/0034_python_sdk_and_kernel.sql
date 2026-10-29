-- The Python SDK and kernel.
--
-- A kernel may end `REQUESTED`, a person having asked for it to be
-- restarted, so `python_kernels` is rebuilt to admit it, by SQLite's own
-- procedure, with foreign key enforcement off and checked before the
-- migration commits, keeping every row. And a person's clean restart sets a
-- session's saved namespace aside: `kernel_namespace_discards` names the
-- latest save at the discard, and the next kernel restores nothing saved at
-- or before it. Nothing is deleted by a discard; the saves stay as the
-- session's artifacts.
--
-- A display an execution produced has no table: it is immutable output,
-- read by replay from `kernel.display.produced`.
--
-- Numbered 0034, which the pre-Milestone-17 reconciliation had planned to
-- take: was built first, takes the next number. Both are unreleased.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- Kernels: `REQUESTED` joins the end reasons
-- ------------------------------------------------------------------------------

CREATE TABLE python_kernels_m18 (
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
    -- A snapshot an earlier kernel of the session saved, or the one a fork
    -- started.
    restored_from_snapshot_id  TEXT REFERENCES kernel_snapshots(id),
    status                     TEXT NOT NULL CHECK (status IN ('RUNNING', 'ENDED')),
    started_at                 TEXT NOT NULL,
    ended_at                   TEXT,
    end_reason                 TEXT
        CHECK (end_reason IS NULL OR end_reason IN
               ('SHUTDOWN', 'RESTARTED', 'UNRESPONSIVE', 'CRASHED', 'HOST_LOST',
                'REQUESTED')),
    -- An end and its reason are set together, and only on an ended kernel.
    CHECK ((status = 'ENDED') = (ended_at IS NOT NULL)),
    CHECK ((status = 'ENDED') = (end_reason IS NOT NULL))
) STRICT;

INSERT INTO python_kernels_m18
    (id, session_id, agent_id, workspace_id, process_id, runtime_id, runtime_version,
     package_fingerprint, protocol_version, restored_from_snapshot_id, status, started_at,
     ended_at, end_reason)
SELECT id, session_id, agent_id, workspace_id, process_id, runtime_id, runtime_version,
       package_fingerprint, protocol_version, restored_from_snapshot_id, status, started_at,
       ended_at, end_reason
FROM python_kernels;

DROP TABLE python_kernels;
ALTER TABLE python_kernels_m18 RENAME TO python_kernels;

-- At most one running kernel per session.
CREATE UNIQUE INDEX python_kernels_running_idx
    ON python_kernels(session_id) WHERE status = 'RUNNING';
CREATE INDEX python_kernels_session_idx ON python_kernels(session_id);

-- ------------------------------------------------------------------------------
-- A session's namespace set aside
-- ------------------------------------------------------------------------------

-- One row per discard, written by `kernel.namespace.discarded` in the same
-- commit. The save it names may be the session's own or, for a fork that has
-- made none, the one the fork started from. Keyed by the session and the save:
-- a second discard with nothing saved since would set aside nothing the first
-- did not, so the store refuses it as one already made.
CREATE TABLE kernel_namespace_discards (
    session_id    TEXT NOT NULL REFERENCES sessions(id),
    snapshot_id   TEXT NOT NULL REFERENCES kernel_snapshots(id),
    discarded_by  TEXT NOT NULL REFERENCES principals(id),
    discarded_at  TEXT NOT NULL,
    PRIMARY KEY (session_id, snapshot_id)
) STRICT;

-- A session's discards in time order; the next restore reads every one.
CREATE INDEX kernel_namespace_discards_session_idx
    ON kernel_namespace_discards(session_id, discarded_at);
