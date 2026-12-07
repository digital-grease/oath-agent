-- What the host found of a verifier's checks.
--
--   * `changeset_verification_evidence` holds, for a verdict, each `PASSED`
--     check the host bound to a command its verifier ran in its view that
--     exited 0: the check's position, the operation and the process that
--     ran it, its exit code and its output's artifacts. Written in the
--     commit that records the verdict. A verdict with none has no row, and
--     every verdict before this migration has none, never upgraded.
--
-- Numbered 0049, the next after 0048. A new table, so no table is rebuilt
-- and every verdict is kept. No event payload's schema version moves:
-- `changeset.verified`'s `evidence` is an optional member.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

CREATE TABLE changeset_verification_evidence (
    verification_id      TEXT NOT NULL REFERENCES changeset_verifications(id),
    check_index          INTEGER NOT NULL CHECK (check_index >= 0),
    operation_id         TEXT NOT NULL REFERENCES operations(id),
    process_id           TEXT NOT NULL REFERENCES processes(id),
    exit_code            INTEGER NOT NULL,
    stdout_artifact_id   TEXT REFERENCES artifacts(id),
    stderr_artifact_id   TEXT REFERENCES artifacts(id),
    PRIMARY KEY (verification_id, check_index)
) STRICT;

CREATE INDEX changeset_verification_evidence_operation_idx
    ON changeset_verification_evidence(operation_id);
CREATE INDEX changeset_verification_evidence_process_idx
    ON changeset_verification_evidence(process_id);
