-- An experiment may vary the agent profiles its runs are made.
-- `experiments.surface` gains `PROFILE`.
--
-- SQLite changes a column's check only by rebuilding its table, and
-- `experiment_trials` and `experiment_phases` reference this one, so it is
-- rebuilt by SQLite's own procedure, with foreign key enforcement off and
-- checked before the migration commits. Its trigger goes with it and is made
-- again.

CREATE TABLE experiments_m14 (
    experiment_id      TEXT    PRIMARY KEY
                           CHECK (experiment_id LIKE 'experiment\_%' ESCAPE '\'),
    manifest_version   INTEGER NOT NULL CHECK (manifest_version >= 1),
    surface            TEXT    NOT NULL CHECK (surface IN
                           ('GRANTED_CAPABILITIES', 'SYSTEM_POLICY', 'MEMORY',
                            'SEMANTIC_RETRIEVAL', 'GRAPH_RETRIEVAL', 'CONTEXT_COMPILER',
                            'SUBAGENTS', 'PYTHON', 'DYNAMIC_ROUTING', 'PROFILE')),
    baseline_variant   TEXT    NOT NULL CHECK (length(CAST(baseline_variant AS BLOB)) BETWEEN 1 AND 256),
    candidate_variant  TEXT    NOT NULL CHECK (length(CAST(candidate_variant AS BLOB)) BETWEEN 1 AND 256),
    run_mode           TEXT    NOT NULL CHECK (run_mode IN ('SEALED_REPLAY', 'LIVE_REENACTMENT')),
    repetitions        INTEGER NOT NULL CHECK (repetitions >= 1),
    seed               TEXT    NOT NULL CHECK (length(seed) = 16),
    search_cases       INTEGER NOT NULL CHECK (search_cases >= 1),
    held_out_cases     INTEGER NOT NULL CHECK (held_out_cases >= 0),
    recorded_at        TEXT    NOT NULL,
    CHECK (baseline_variant <> candidate_variant)
) STRICT;

INSERT INTO experiments_m14 SELECT * FROM experiments;
DROP TABLE experiments;
ALTER TABLE experiments_m14 RENAME TO experiments;

CREATE INDEX experiments_surface_idx ON experiments(surface, recorded_at);

CREATE TRIGGER experiments_no_update BEFORE UPDATE ON experiments
BEGIN
    SELECT RAISE(ABORT, 'an experiment is immutable');
END;
