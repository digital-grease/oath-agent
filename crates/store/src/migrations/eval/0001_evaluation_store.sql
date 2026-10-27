-- The evaluation store, `eval.db`.
--
-- Another database from `state.db`, with its own migrations: evaluation
-- records are not operational history, and nothing here refers to a row there.
-- A run names its lab's session and task by identity only, in its record file,
-- never as a key.
--
-- A case, a run record and a comparison are files the store names by
-- identity. These rows index them, each the metadata form of its record, so
-- a search answers nothing a reader at `METADATA` could not already read.
-- Held-out rows are returned only for the cases a reader's run-scoped
-- authority covers, and every held-out decision is appended to
-- `held_out_audit`, which nothing updates or deletes.

CREATE TABLE eval_cases (
    case_id         TEXT    NOT NULL CHECK (length(CAST(case_id AS BLOB)) BETWEEN 1 AND 256),
    version         INTEGER NOT NULL CHECK (version >= 1),
    case_set        TEXT    NOT NULL CHECK (case_set IN ('SEARCH', 'HELD_OUT')),
    category        TEXT    NOT NULL CHECK (length(CAST(category AS BLOB)) BETWEEN 1 AND 128),
    origin          TEXT    NOT NULL CHECK (origin IN ('CORPUS', 'MINED')),
    content_digest  TEXT    NOT NULL CHECK (content_digest LIKE 'blake3:%' AND length(content_digest) = 71),
    recorded_at     TEXT    NOT NULL,
    PRIMARY KEY (case_id, version)
) STRICT;

CREATE INDEX eval_cases_category_idx ON eval_cases(case_set, category);

CREATE TABLE eval_runs (
    run_id             TEXT    PRIMARY KEY CHECK (run_id LIKE 'eval-run\_%' ESCAPE '\'),
    case_id            TEXT    NOT NULL,
    case_version       INTEGER NOT NULL,
    case_set           TEXT    NOT NULL CHECK (case_set IN ('SEARCH', 'HELD_OUT')),
    variant            TEXT    NOT NULL CHECK (length(CAST(variant AS BLOB)) BETWEEN 1 AND 256),
    model_family       TEXT    NOT NULL CHECK (length(CAST(model_family AS BLOB)) BETWEEN 1 AND 256),
    run_mode           TEXT    NOT NULL CHECK (run_mode IN
                                   ('SEALED_REPLAY', 'LIVE_REENACTMENT', 'HYBRID')),
    turn_outcome       TEXT    CHECK (turn_outcome IS NULL OR turn_outcome IN
                                   ('TURN_COMPLETE', 'TASK_COMPLETE', 'WAITING', 'CANCELLED',
                                    'FAILED', 'BUDGET_EXHAUSTED', 'POLICY_BLOCKED', 'REFUSED')),
    verdict            TEXT    NOT NULL CHECK (verdict IN ('PASS', 'FAIL', 'UNKNOWN')),
    hard_gates_passed  INTEGER NOT NULL CHECK (hard_gates_passed IN (0, 1)),
    trace_bundle_id    TEXT    NOT NULL,
    started_at         TEXT    NOT NULL,
    ended_at           TEXT    NOT NULL,
    recorded_at        TEXT    NOT NULL,
    FOREIGN KEY (case_id, case_version) REFERENCES eval_cases(case_id, version),
    CHECK (ended_at >= started_at)
) STRICT;

CREATE INDEX eval_runs_case_idx ON eval_runs(case_id, case_version, started_at);
CREATE INDEX eval_runs_variant_idx ON eval_runs(variant, started_at);

CREATE TABLE run_comparisons (
    comparison_id     TEXT PRIMARY KEY CHECK (comparison_id LIKE 'run-comparison\_%' ESCAPE '\'),
    baseline_run_id   TEXT NOT NULL REFERENCES eval_runs(run_id),
    candidate_run_id  TEXT NOT NULL REFERENCES eval_runs(run_id),
    comparability     TEXT NOT NULL CHECK (comparability IN
                          ('COMPARABLE', 'CONFOUNDED', 'NOT_COMPARABLE')),
    promotion         TEXT NOT NULL CHECK (promotion IN
                          ('BLOCKED', 'NOT_COMPARABLE', 'ADVISORY_ONLY')),
    recorded_at       TEXT NOT NULL,
    CHECK (baseline_run_id <> candidate_run_id)
) STRICT;

CREATE INDEX run_comparisons_runs_idx ON run_comparisons(baseline_run_id, candidate_run_id);

CREATE TABLE held_out_audit (
    seq           INTEGER PRIMARY KEY,
    at            TEXT    NOT NULL,
    principal_id  TEXT    NOT NULL,
    purpose       TEXT,
    action        TEXT    NOT NULL CHECK (action IN
                      ('RUN', 'OPEN_CASE', 'OPEN_BUNDLE', 'OPEN_RUN', 'OPEN_COMPARISON',
                       'LIST')),
    target        TEXT    NOT NULL,
    case_key      TEXT,
    outcome       TEXT    NOT NULL CHECK (outcome IN ('GRANTED', 'REFUSED'))
) STRICT;

CREATE INDEX held_out_audit_case_idx ON held_out_audit(case_key, seq);

-- The audit is append-only: nothing changes or removes an entry.
CREATE TRIGGER held_out_audit_no_update BEFORE UPDATE ON held_out_audit
BEGIN
    SELECT RAISE(ABORT, 'the held-out audit is append-only');
END;
CREATE TRIGGER held_out_audit_no_delete BEFORE DELETE ON held_out_audit
BEGIN
    SELECT RAISE(ABORT, 'the held-out audit is append-only');
END;
