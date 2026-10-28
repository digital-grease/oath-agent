-- The harness policy's four tables are variant surfaces an experiment may
-- change one at a time, and a person promotes what an experiment found.
-- `experiments.surface` gains `MEMORY_RANKING`, `RECALL_REQUESTS`,
-- `CONTEXT_BUDGET` and `TOOL_PRESENTATION`, rebuilt as migration 0006 rebuilt
-- it; `promotions` records each promotion, append-only.

CREATE TABLE experiments_m14 (
    experiment_id      TEXT    PRIMARY KEY
                           CHECK (experiment_id LIKE 'experiment\_%' ESCAPE '\'),
    manifest_version   INTEGER NOT NULL CHECK (manifest_version >= 1),
    surface            TEXT    NOT NULL CHECK (surface IN
                           ('GRANTED_CAPABILITIES', 'SYSTEM_POLICY', 'MEMORY',
                            'SEMANTIC_RETRIEVAL', 'GRAPH_RETRIEVAL', 'CONTEXT_COMPILER',
                            'SUBAGENTS', 'PYTHON', 'DYNAMIC_ROUTING', 'PROFILE',
                            'MEMORY_RANKING', 'RECALL_REQUESTS', 'CONTEXT_BUDGET',
                            'TOOL_PRESENTATION')),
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

-- What a person promoted from an experiment: the harness policy, or a
-- profile, at the version written and by the digest of what was written.
CREATE TABLE promotions (
    experiment_id  TEXT    NOT NULL REFERENCES experiments(experiment_id),
    subject        TEXT    NOT NULL CHECK (length(CAST(subject AS BLOB)) BETWEEN 1 AND 128),
    surface        TEXT    NOT NULL CHECK (surface IN
                       ('PROFILE', 'MEMORY_RANKING', 'RECALL_REQUESTS', 'CONTEXT_BUDGET',
                        'TOOL_PRESENTATION')),
    version        INTEGER NOT NULL CHECK (version >= 1),
    digest         TEXT    NOT NULL CHECK (length(digest) BETWEEN 1 AND 128),
    promoted_by    TEXT    NOT NULL,
    promoted_at    TEXT    NOT NULL,
    PRIMARY KEY (experiment_id, subject)
) STRICT;

CREATE TRIGGER promotions_no_update BEFORE UPDATE ON promotions
BEGIN
    SELECT RAISE(ABORT, 'a promotion is append-only');
END;
CREATE TRIGGER promotions_no_delete BEFORE DELETE ON promotions
BEGIN
    SELECT RAISE(ABORT, 'a promotion is append-only');
END;
