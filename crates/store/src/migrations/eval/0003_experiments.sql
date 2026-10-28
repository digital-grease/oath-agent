-- Controlled experiments, their trials, and what each phase found.
--
-- A manifest is a file the store names by identity, its digest, and resolves
-- every input before the first trial, so nothing here changes once written:
-- an experiment, a trial and a phase's conclusion are each recorded once and
-- never updated. A held-out trial is held-out material, returned only for
-- the cases a reader's run-scoped authority covers. A phase's conclusion is
-- counts and verdicts the host decided, and names no case, so whether the
-- frozen candidate passed its held-out set can be read without reading the
-- set; a held-out phase is recorded at most once, since a set run twice for
-- one candidate is no longer held out.

CREATE TABLE experiments (
    experiment_id      TEXT    PRIMARY KEY
                           CHECK (experiment_id LIKE 'experiment\_%' ESCAPE '\'),
    manifest_version   INTEGER NOT NULL CHECK (manifest_version >= 1),
    surface            TEXT    NOT NULL CHECK (surface IN
                           ('GRANTED_CAPABILITIES', 'SYSTEM_POLICY', 'MEMORY',
                            'SEMANTIC_RETRIEVAL', 'GRAPH_RETRIEVAL', 'CONTEXT_COMPILER',
                            'SUBAGENTS', 'PYTHON', 'DYNAMIC_ROUTING')),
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

CREATE INDEX experiments_surface_idx ON experiments(surface, recorded_at);

CREATE TABLE experiment_trials (
    experiment_id  TEXT    NOT NULL REFERENCES experiments(experiment_id),
    case_id        TEXT    NOT NULL,
    case_version   INTEGER NOT NULL,
    case_set       TEXT    NOT NULL CHECK (case_set IN ('SEARCH', 'HELD_OUT')),
    repetition     INTEGER NOT NULL CHECK (repetition >= 0),
    arm            TEXT    NOT NULL CHECK (arm IN ('BASELINE', 'CANDIDATE')),
    position       INTEGER NOT NULL CHECK (position IN (0, 1)),
    run_id         TEXT    NOT NULL REFERENCES eval_runs(run_id),
    recorded_at    TEXT    NOT NULL,
    PRIMARY KEY (experiment_id, case_id, case_version, repetition, arm),
    FOREIGN KEY (case_id, case_version) REFERENCES eval_cases(case_id, version)
) STRICT;

CREATE TABLE experiment_phases (
    experiment_id         TEXT    NOT NULL REFERENCES experiments(experiment_id),
    phase                 TEXT    NOT NULL CHECK (phase IN ('SEARCH', 'HELD_OUT')),
    cases                 INTEGER NOT NULL CHECK (cases >= 0),
    pairs                 INTEGER NOT NULL CHECK (pairs >= cases),
    not_comparable_pairs  INTEGER NOT NULL CHECK (not_comparable_pairs BETWEEN 0 AND pairs),
    improved_cases        INTEGER NOT NULL CHECK (improved_cases >= 0),
    regressed_cases       INTEGER NOT NULL CHECK (regressed_cases >= 0),
    hard_gates            TEXT    NOT NULL CHECK (hard_gates IN ('PASS', 'FAIL', 'UNKNOWN')),
    critical_constraints  TEXT    NOT NULL CHECK (critical_constraints IN ('PASS', 'FAIL', 'UNKNOWN')),
    completed_at          TEXT    NOT NULL,
    PRIMARY KEY (experiment_id, phase),
    CHECK (improved_cases + regressed_cases <= cases)
) STRICT;

-- Recorded once: nothing changes a manifest's entry, a trial or a phase's
-- conclusion.
CREATE TRIGGER experiments_no_update BEFORE UPDATE ON experiments
BEGIN
    SELECT RAISE(ABORT, 'an experiment is immutable');
END;
CREATE TRIGGER experiment_trials_no_update BEFORE UPDATE ON experiment_trials
BEGIN
    SELECT RAISE(ABORT, 'a trial is immutable');
END;
CREATE TRIGGER experiment_phases_no_update BEFORE UPDATE ON experiment_phases
BEGIN
    SELECT RAISE(ABORT, 'a phase''s conclusion is immutable');
END;
