-- Routing regret.
--
-- A study weighs one run's routing choice: the run, whose router chose
-- among several eligible routes, and a run of the same case on each other
-- route, held to it. The study's record is a file the store names by
-- identity; these rows index it. Regret is measured on search cases only,
-- so no row here is held-out material. Each is written once.

CREATE TABLE routing_regrets (
    regret_id            TEXT    PRIMARY KEY
                             CHECK (regret_id LIKE 'routing-regret\_%' ESCAPE '\'),
    run_id               TEXT    NOT NULL REFERENCES eval_runs(run_id),
    case_id              TEXT    NOT NULL,
    case_version         INTEGER NOT NULL,
    selected_deployment  TEXT    NOT NULL CHECK (length(CAST(selected_deployment AS BLOB)) BETWEEN 1 AND 256),
    best_deployment      TEXT    CHECK (best_deployment IS NULL OR length(CAST(best_deployment AS BLOB)) BETWEEN 1 AND 256),
    alternatives         INTEGER NOT NULL CHECK (alternatives >= 1),
    regret_ppm           INTEGER CHECK (regret_ppm IS NULL OR regret_ppm BETWEEN 0 AND 1000000),
    recorded_at          TEXT    NOT NULL,
    FOREIGN KEY (case_id, case_version) REFERENCES eval_cases(case_id, version),
    CHECK ((regret_ppm IS NULL) = (best_deployment IS NULL))
) STRICT;

CREATE INDEX routing_regrets_run_idx ON routing_regrets(run_id);

CREATE TABLE routing_regret_runs (
    regret_id   TEXT NOT NULL REFERENCES routing_regrets(regret_id),
    deployment  TEXT NOT NULL CHECK (length(CAST(deployment AS BLOB)) BETWEEN 1 AND 256),
    run_id      TEXT NOT NULL REFERENCES eval_runs(run_id),
    PRIMARY KEY (regret_id, deployment)
) STRICT;

CREATE TRIGGER routing_regrets_no_update BEFORE UPDATE ON routing_regrets
BEGIN
    SELECT RAISE(ABORT, 'a regret study is immutable');
END;
CREATE TRIGGER routing_regret_runs_no_update BEFORE UPDATE ON routing_regret_runs
BEGIN
    SELECT RAISE(ABORT, 'a regret study is immutable');
END;
