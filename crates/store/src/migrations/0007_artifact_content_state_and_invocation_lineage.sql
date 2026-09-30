-- Two rulings of 2026-09-28, in one migration because they ship together.
--
-- A separate migration rather than an edit to an earlier one, which has
-- shipped: its checksum is recorded wherever it ran, and the checksum guard
-- would refuse every such database at startup rather than upgrade it.
--
-- 1. An artifact's content is separate from its identity. A purge removes the
--    bytes and keeps the row, so `event_artifact_refs`, operation input and
--    output, and an invocation's output schema keep resolving to it. The
--    foreign keys are not touched: referential integrity is the point. Every
--    row written before this column existed held its bytes, so the default is
--    the truth for them.
ALTER TABLE artifacts
    ADD COLUMN content_state TEXT NOT NULL DEFAULT 'AVAILABLE';
ALTER TABLE artifacts
    ADD COLUMN purged_at TEXT;

-- 2. Every provider attempt is its own invocation, with its lineage. Every
--    invocation written before these columns existed was a first attempt.
ALTER TABLE inference_invocations
    ADD COLUMN attempt_index INTEGER NOT NULL DEFAULT 1;
ALTER TABLE inference_invocations
    ADD COLUMN retry_of_invocation_id TEXT REFERENCES inference_invocations(id);
ALTER TABLE inference_invocations
    ADD COLUMN retry_reason TEXT;
