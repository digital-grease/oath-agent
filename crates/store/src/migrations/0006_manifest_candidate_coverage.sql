-- Whether a manifest's excluded list is the whole of what was left out.
--
-- A separate migration rather than an edit to 0001, which has shipped: its
-- checksum is recorded wherever it ran, and the checksum guard would refuse
-- every such database at startup rather than upgrade it.
--
-- `NOT NULL DEFAULT 'UNKNOWN'`, because every manifest written before this
-- column existed says nothing about its coverage, and reading one back as
-- `COMPLETE` would turn a missing record into a claim that a source was never a
-- candidate. The default is the honest answer for those rows, not a placeholder.
--
-- The companion change, `ExcludedCandidate.source_ref`, needs no migration: the
-- excluded list is stored as JSON, and an entry without the key reads back with
-- no source.
ALTER TABLE context_manifests
    ADD COLUMN excluded_candidates_coverage TEXT NOT NULL DEFAULT 'UNKNOWN';
