-- Each run names the lab that ran it, and a person's scores of rubric oracles
-- are kept beside the runs they score.
--
-- Labs share one evaluation directory, so its history can be searched across
-- them, while each keeps its own `state.db`: a run's bundle is read from its
-- lab's store. `lab` is that lab's directory relative to the evaluation
-- directory. A run recorded before this migration was a lab's own, kept in
-- the lab's `exports/`, whose store is the directory above.
--
-- A run record is immutable, so a score is a row of its own. The latest score
-- of an oracle is its verdict; earlier ones stay, since changing one's mind
-- is part of the record.

ALTER TABLE eval_runs ADD COLUMN lab TEXT NOT NULL DEFAULT '..'
    CHECK (length(CAST(lab AS BLOB)) BETWEEN 1 AND 512);

CREATE TABLE rubric_scores (
    seq           INTEGER PRIMARY KEY,
    run_id        TEXT    NOT NULL REFERENCES eval_runs(run_id),
    oracle_index  INTEGER NOT NULL CHECK (oracle_index >= 0),
    verdict       TEXT    NOT NULL CHECK (verdict IN ('PASS', 'FAIL')),
    scored_by     TEXT    NOT NULL,
    scored_at     TEXT    NOT NULL
) STRICT;

CREATE INDEX rubric_scores_run_idx ON rubric_scores(run_id, oracle_index, seq);
