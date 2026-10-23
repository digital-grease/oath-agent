-- The operation journal's outbox mark and a person's settlement of an UNKNOWN (item
-- 2).
--
-- `dispatched_at` is set by `operation.dispatched`, a commit of its own just
-- before an effect leaves the host's hands. An operation STARTED and never
-- marked was definitely never sent, which recovery settles CANCELLED. Every
-- operation journaled before this migration lacks the mark, so one that is
-- STARTED and unsettled is given `started_at` here: such an operation may
-- have reached its effect, and the absence a new operation not yet dispatched
-- shares must not be what it is read by.

ALTER TABLE operations ADD COLUMN dispatched_at TEXT;

UPDATE operations SET dispatched_at = started_at
    WHERE status = 'STARTED' AND started_at IS NOT NULL;

-- A person's settlement of an UNKNOWN operation, the one move out of UNKNOWN
-- there is. The three are set together or not at all; the repository writes
-- them in one statement and only from UNKNOWN.
ALTER TABLE operations ADD COLUMN resolution TEXT
    CHECK (resolution IS NULL OR resolution IN ('HAPPENED', 'DID_NOT_HAPPEN'));
ALTER TABLE operations ADD COLUMN resolved_by TEXT REFERENCES principals(id);
ALTER TABLE operations ADD COLUMN resolved_at TEXT;
